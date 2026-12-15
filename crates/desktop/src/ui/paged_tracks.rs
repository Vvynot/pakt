//! The same row and interaction model as the in-memory tracks. The only
//! difference is where a visible row gets its immutable time bins.
use super::*;
use protocol_analyzer_paged_history::lanes::{Catalog, List};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
struct Selector {
    spec: List,
    shown: Option<Arc<Catalog>>,
    latest: Option<Arc<Catalog>>,
    last_reorder_at: Option<Instant>,
}

impl Selector {
    fn clear(&mut self) {
        self.shown = None;
        self.latest = None;
        self.last_reorder_at = None;
    }

    fn accept(&mut self, data: Arc<Catalog>, live: bool, now: Instant) -> Option<Duration> {
        if self
            .shown
            .as_ref()
            .is_some_and(|shown| Arc::ptr_eq(shown, &data))
        {
            return None;
        }
        let remaining = self
            .last_reorder_at
            .and_then(|last| Duration::from_secs(2).checked_sub(now.duration_since(last)));
        if let (true, Some(shown), Some(delay)) = (live, &self.shown, remaining) {
            if !delay.is_zero() {
                if !self
                    .latest
                    .as_ref()
                    .is_some_and(|old| Arc::ptr_eq(old, &data))
                {
                    // A temporarily displaced owner keeps its slot until the next
                    // ranking. Refresh counters by full identity, never by PID alone.
                    let mut rows = shown.rows.clone();
                    for owner in &data.rows {
                        if let Some(slot) = rows.iter_mut().find(|old| {
                            (old.effective, old.pid, &old.name)
                                == (owner.effective, owner.pid, &owner.name)
                        }) {
                            slot.clone_from(owner);
                        } else if rows.len() < protocol_analyzer_paged_history::lanes::PAGE_SIZE {
                            rows.push(owner.clone());
                        }
                    }
                    self.shown = Some(Arc::new(Catalog {
                        rows,
                        more: data.more,
                    }));
                    self.latest = Some(data);
                }
                return Some(delay);
            }
        }
        self.last_reorder_at = live.then_some(now);
        self.latest = None;
        self.shown = Some(data);
        None
    }
}

struct Lane {
    key: TrackScope,
    label: String,
    tooltip: String,
    rule: PacketFilterSet,
}

impl Lane {
    fn automatic(
        lang: crate::i18n::Language,
        owner: &protocol_analyzer_paged_history::lanes::Lane,
        by_pid: bool,
    ) -> Option<Self> {
        let (key, label, rule) = if by_pid {
            let record = source::AppKey {
                effective: owner.effective,
                pid: owner.pid,
                name: owner.name.clone(),
            };
            let mut label = app_key_name(&record);
            if owner.effective {
                label.push_str(crate::i18n::t(lang, " · Effective", " · 有效"))
            }
            (
                TrackScope::App(Some(record.clone())),
                label,
                FilterPredicate::Application(Some(record)),
            )
        } else {
            let name = owner.name.as_ref()?;
            let id = egui::Id::new(("reported-owner", name)).value();
            (
                TrackScope::RecordedName(id, name.clone()),
                name.clone(),
                FilterPredicate::ProcessName(name.clone()),
            )
        };
        let rule = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: rule,
            }],
        )
        .ok()?;
        let tooltip = if lang.is_en() {
            format!("{} · {} frames · {} B", label, owner.frames, owner.bytes)
        } else {
            format!("{} · {} 帧 · {} B", label, owner.frames, owner.bytes)
        };
        Some(Self {
            key,
            label,
            tooltip,
            rule,
        })
    }
}
impl Analyzer {
    fn lane_selection_key(&self) -> egui::Id {
        egui::Id::new((
            "paged-lane-choice",
            self.session_generation,
            self.viewport_provider
                .as_ref()
                .and_then(|p| p.local_section()),
        ))
    }
    fn paged_scope_controls(&mut self, ui: &mut egui::Ui) {
        if self.track_scope == TrackScope::Overall {
            return;
        }
        let lang = crate::i18n::current(ui.ctx());
        let scope_label = self.track_scope_label();
        let mut reset_scope = false;
        egui::Frame::new()
            .fill(theme::SELECTION)
            .stroke(egui::Stroke::new(
                1.0_f32,
                theme::with_alpha(theme::ACCENT, 64),
            ))
            .corner_radius(8.0)
            .inner_margin(egui::Margin::symmetric(8, 2))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    theme::controls::compact_row(ui);
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let (_, dot) =
                        ui.allocate_space(egui::vec2(7.0, theme::COMPACT_HEIGHT - 4.0));
                    ui.painter().circle_filled(dot.center(), 3.0, theme::ACTIVE);
                    let focus_text = if lang.is_en() {
                        format!("Focused Track: {scope_label}")
                    } else {
                        format!("聚焦轨道: {scope_label}")
                    };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(focus_text)
                                .size(theme::CAPTION_TEXT_SIZE)
                                .color(theme::ACCENT_STRONG),
                        )
                        .truncate(),
                    );
                    let (sep, _) = ui.allocate_exact_size(
                        egui::vec2(1.0, theme::COMPACT_HEIGHT - 10.0),
                        egui::Sense::hover(),
                    );
                    ui.painter().vline(
                        sep.center().x,
                        sep.y_range(),
                        egui::Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 56)),
                    );
                    let back = ui
                        .scope(|ui| {
                            let widgets = &mut ui.visuals_mut().widgets;
                            widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
                            widgets.inactive.bg_stroke = egui::Stroke::NONE;
                            widgets.hovered.weak_bg_fill = theme::with_alpha(theme::ACCENT, 26);
                            widgets.hovered.bg_stroke = egui::Stroke::NONE;
                            widgets.active.weak_bg_fill = theme::with_alpha(theme::ACCENT, 44);
                            widgets.active.bg_stroke = egui::Stroke::NONE;
                            ui.add(
                                egui::Button::new(
                                    egui::RichText::new(crate::i18n::t(
                                        lang,
                                        "Back to All",
                                        "返回总体",
                                    ))
                                    .size(theme::CAPTION_TEXT_SIZE)
                                    .color(theme::ACCENT_STRONG)
                                    .strong(),
                                )
                                .small()
                                .min_size(egui::vec2(0.0, theme::COMPACT_HEIGHT - 4.0))
                                .corner_radius(6.0)
                                .wrap_mode(egui::TextWrapMode::Extend),
                            )
                        })
                        .inner
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Clear track focus and return to overall traffic",
                            "取消轨道聚焦，返回总体视图",
                        ));
                    if back.clicked() {
                        reset_scope = true;
                    }
                });
            });
        if reset_scope {
            self.set_scope(TrackScope::Overall);
            self.rebuild_filter();
            workbench_integration::invalidate(ui.ctx(), self.session_generation);
            ui.ctx().request_repaint();
        }
    }

    pub(super) fn paged_lane_switch(&mut self, ui: &mut egui::Ui, apps: bool, processes: bool) {
        let key = self.lane_selection_key();
        let mut choice = ui
            .ctx()
            .data(|d| d.get_temp::<Selector>(key))
            .unwrap_or_default();
        let lang = crate::i18n::current(ui.ctx());
        let before = choice.spec;
        if apps && processes {
            theme::controls::choices(
                ui,
                &mut choice.spec.by_pid,
                &[
                    (false, crate::i18n::t(lang, "Apps", "应用")),
                    (true, crate::i18n::t(lang, "Processes", "进程")),
                ],
            );
        } else {
            choice.spec.by_pid = processes;
        }
        if choice.spec.by_pid != before.by_pid {
            choice.spec.page = 0
        }
        if choice.spec.page > 0 || choice.shown.as_ref().is_some_and(|c| c.more) {
            egui::Frame::new()
                .fill(theme::PANEL)
                .stroke(egui::Stroke::new(1.0_f32, theme::HAIRLINE))
                .corner_radius(8.0)
                .inner_margin(egui::Margin::symmetric(2, 0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        if ui
                            .add_enabled_ui(choice.spec.page > 0, |ui| {
                                theme::controls::step_button(
                                    ui,
                                    "‹",
                                    crate::i18n::t(lang, "Previous group", "上一组"),
                                )
                            })
                            .inner
                            .clicked()
                        {
                            choice.spec.page -= 1;
                        }
                        ui.label(
                            egui::RichText::new((choice.spec.page + 1).to_string())
                                .font(theme::numeric(theme::CAPTION_TEXT_SIZE))
                                .color(theme::MUTED),
                        );
                        if ui
                            .add_enabled_ui(
                                choice.shown.as_ref().is_some_and(|c| c.more),
                                |ui| {
                                    theme::controls::step_button(
                                        ui,
                                        "›",
                                        crate::i18n::t(lang, "Next group", "下一组"),
                                    )
                                },
                            )
                            .inner
                            .clicked()
                        {
                            choice.spec.page += 1;
                        }
                    });
                });
        }
        if choice.spec != before {
            choice.clear();
            ui.ctx().data_mut(|d| d.insert_temp(key, choice));
            ui.ctx().request_repaint();
        }
        if self.track_scope != TrackScope::Overall {
            ui.add_space(4.0);
            self.paged_scope_controls(ui);
        }
    }

    pub(super) fn paged_timeline_tracks(
        &mut self,
        ui: &mut egui::Ui,
        height: f32,
        apps: bool,
        processes: bool,
    ) {
        let header_had_lane_switch = (apps || processes)
            && self
                .viewport_provider
                .as_ref()
                .is_some_and(|p| p.supports_tracks());
        let mut header_overhead = 32.0;
        if !header_had_lane_switch && self.track_scope != TrackScope::Overall {
            ui.horizontal(|ui| {
                theme::controls::compact_row(ui);
                self.paged_scope_controls(ui);
            });
            header_overhead += theme::COMPACT_HEIGHT + ui.spacing().item_spacing.y;
        }
        let range = self.view;
        let gen = self.session_generation;
        let overlays = LaneOverlays {
            guides: self.selection.filter(|_| self.show_comparison_guides),
            follow_end: self
                .live_follow_endpoint()
                .or_else(|| Some(self.timeline_duration())),
            support_start: self.timeline_support_start(),
            clock_origin: self.clock_origin(),
            ..Default::default()
        };
        let lang = crate::i18n::current(ui.ctx());
        let mut rows: Vec<_> = self
            .custom_tracks
            .iter()
            .filter(|track| track.visible)
            .map(|track| {
                let rule_text = packet_filter_ui::filter_label(&track.filter);
                let pinned_hint = crate::i18n::t(
                    lang,
                    "Pinned to menu bar monitor",
                    "已开启顶部状态栏独立盯盘",
                );
                let tooltip = if track.pin_to_status_bar {
                    if rule_text.is_empty() {
                        pinned_hint.to_owned()
                    } else {
                        format!("{rule_text}\n{pinned_hint}")
                    }
                } else {
                    rule_text
                };
                Lane {
                    key: TrackScope::Custom(track.id),
                    label: track.lane_label(),
                    tooltip,
                    rule: track.filter.clone(),
                }
            })
            .collect();
        let reveal = self.reveal_custom_track.take().and_then(|id| {
            rows.iter()
                .position(|row| row.key == TrackScope::Custom(id))
        });
        let collapsing = !self.timeline_tracks_expanded && self.timeline_tracks_memo.animating;
        let key = self.lane_selection_key();
        let mut choice = ui
            .ctx()
            .data(|d| d.get_temp::<Selector>(key))
            .unwrap_or_default();
        let provider = self
            .viewport_provider
            .as_mut()
            .expect("paged lane provider");
        if collapsing {
            provider.close_catalog();
        }
        if (apps || processes) && provider.supports_tracks() {
            if !apps || !processes {
                if choice.spec.by_pid != processes {
                    choice = Selector::default()
                }
                choice.spec.by_pid = processes;
            }
            if !collapsing {
                let hold = ui.ctx().is_using_pointer() || self.track_drag_start.is_some();
                match provider.track_catalog(ui.ctx(), self.show_idle_tracks, choice.spec) {
                    Ok(Some(data)) if !hold || choice.shown.is_none() => {
                        if data.rows.is_empty() && choice.spec.page > 0 {
                            choice.spec.page = 0;
                            choice.clear();
                            ui.ctx().request_repaint();
                        } else if let Some(delay) =
                            choice.accept(data, provider.is_appending(), Instant::now())
                        {
                            ui.ctx().request_repaint_after(delay);
                        }
                    }
                    Ok(None) => {}
                    Err(message) => {
                        choice.clear();
                        egui::Frame::new()
                            .fill(theme::ERROR_SURFACE)
                            .stroke(egui::Stroke::new(
                                1.0_f32,
                                theme::with_alpha(theme::ERROR, 64),
                            ))
                            .corner_radius(8.0)
                            .inner_margin(egui::Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(crate::i18n::t(
                                        lang,
                                        "Unable to read processes right now",
                                        "暂时无法读取进程",
                                    ))
                                    .size(theme::CAPTION_TEXT_SIZE)
                                    .color(theme::ERROR),
                                )
                                .on_hover_text(message);
                            });
                    }
                    _ => {}
                }
            }
            if let Some(catalog) = choice.shown.as_ref() {
                for owner in &catalog.rows {
                    if let Some(row) = Lane::automatic(lang, owner, choice.spec.by_pid) {
                        rows.push(row)
                    }
                }
            }
            if !collapsing {
                ui.ctx().data_mut(|d| d.insert_temp(key, choice));
            }
        }

        if self.timeline_tracks_memo.generation != gen {
            self.timeline_tracks_memo.clear();
            self.timeline_tracks_memo.generation = gen;
        }
        let cache = &mut self.timeline_tracks_memo.paged_geometry;
        let bins_cache = &mut self.timeline_tracks_memo.paged_bins;
        let mut visible = Vec::new();
        let mut action = None;
        if !collapsing {
            provider.begin_tracks();
        }
        ui.scope(|ui| {
            let scroll = &mut ui.style_mut().spacing.scroll;
            scroll.floating = true;
            scroll.floating_allocated_width = 0.0;
            let mut area = egui::ScrollArea::vertical()
                .id_salt(("timeline-tracks", gen, key))
                .max_height((height - header_overhead).max(0.0))
                .min_scrolled_height(0.0)
                .auto_shrink([false, true]);
            if let Some(index) = reveal {
                area = area.vertical_scroll_offset(
                    index as f32 * (TRACK_ROW_HEIGHT + ui.spacing().item_spacing.y),
                );
            }
            area.show_rows(ui, TRACK_ROW_HEIGHT, rows.len(), |ui, indices| {
                for row in &rows[indices] {
                    let (result, waiting) = if collapsing {
                        (Ok(bins_cache.get(&row.key).cloned()), false)
                    } else {
                        let res = provider.lane_bins(&row.key, &row.rule, ui.ctx());
                        let waiting = matches!(res, Ok(None));
                        if let Ok(Some(ref bins)) = res {
                            bins_cache.insert(row.key.clone(), bins.clone());
                        }
                        (res, waiting)
                    };
                    let tooltip = result.as_ref().err().unwrap_or(&row.tooltip);
                    let data = result.as_ref().ok().and_then(Option::as_ref);
                    let geometry = cache.entry(row.key.clone()).or_default();
                    visible.push(row.key.clone());
                    let draw = ui
                        .push_id((gen, &row.key), |ui| {
                            timeline_ui::draw_paged_traffic_row(
                                ui,
                                &row.label,
                                data,
                                range,
                                self.selection,
                                self.track_scope == row.key,
                                row.key.clone(),
                                self.chart_style,
                                LaneOverlays {
                                    preparing: waiting,
                                    tooltip: (!tooltip.is_empty()).then_some(tooltip.as_str()),
                                    ..overlays
                                },
                                geometry,
                            )
                        })
                        .inner;
                    if draw.is_some() {
                        action = draw;
                    }
                }
            });
        });
        if !collapsing {
            provider.end_tracks();
            cache.retain(|scope, _| visible.contains(scope));
            bins_cache.retain(|scope, _| visible.contains(scope));
        }
        self.apply_lane_action(ui, range, action);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_owners_refresh_counters_and_append_without_displacing_slots() {
        let mut choice = Selector::default();
        let now = Instant::now();
        let data = |rows: &[(i32, u64)]| {
            Arc::new(Catalog {
                rows: rows
                    .iter()
                    .map(
                        |&(pid, frames)| protocol_analyzer_paged_history::lanes::Lane {
                            effective: false,
                            name: Some("browser".into()),
                            pid: Some(pid),
                            frames,
                            bytes: frames * 100,
                        },
                    )
                    .collect(),
                more: false,
            })
        };
        let order = |choice: &Selector| {
            choice
                .shown
                .as_ref()
                .unwrap()
                .rows
                .iter()
                .map(|r| (r.pid.unwrap(), r.frames))
                .collect::<Vec<_>>()
        };
        choice.accept(data(&[(1, 9), (2, 8)]), true, now);
        let newer = data(&[(3, 15), (2, 12), (1, 10)]);
        let delay = choice.accept(newer.clone(), true, now + Duration::from_millis(900));
        assert_eq!(delay, Some(Duration::from_millis(1100)));
        assert_eq!(order(&choice), [(1, 10), (2, 12), (3, 15)]);
        choice.accept(newer, true, now + Duration::from_secs(2));
        assert_eq!(order(&choice), [(3, 15), (2, 12), (1, 10)]);
        choice.accept(data(&[(1, 12)]), false, now + Duration::from_secs(2));
        assert_eq!(order(&choice), [(1, 12)]);
    }

    #[test]
    fn paged_lane_switch_and_scope_pill_toggle_mode_and_reset_scope() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);
        let mut app = Analyzer::new(&cc);
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let custom_id = app.add_custom_track("Web 流量".into(), PacketFilterSet::default());
        app.set_scope(TrackScope::Custom(custom_id));

        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(640.0, 240.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            theme::control_row(ui);
                            app.paged_lane_switch(ui, true, true);
                        });
                    });
                },
            )
        };
        let _ = render(&mut app, vec![]);
        let out = render(&mut app, vec![]);
        let find_center = |out: &egui::FullOutput, label: &str| {
            out.shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == label => {
                        Some(egui::Rect::from_min_size(text.pos, text.galley.size()).center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing label {label}"))
        };
        assert!(out.shapes.iter().any(|s| match &s.shape {
            egui::Shape::Rect(r) => {
                r.fill == theme::SELECTION && r.corner_radius == egui::CornerRadius::same(8)
            }
            _ => false,
        }));
        let _ = find_center(&out, "聚焦轨道: Web 流量");
        let process_pos = find_center(&out, "进程");
        for pressed in [true, false] {
            let _ = render(
                &mut app,
                vec![
                    egui::Event::PointerMoved(process_pos),
                    egui::Event::PointerButton {
                        pos: process_pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        let key = app.lane_selection_key();
        let choice = ctx
            .data(|d| d.get_temp::<Selector>(key))
            .expect("lane choice stored");
        assert!(choice.spec.by_pid);

        let reset_pos = find_center(&out, "返回总体");
        for pressed in [true, false] {
            let _ = render(
                &mut app,
                vec![
                    egui::Event::PointerMoved(reset_pos),
                    egui::Event::PointerButton {
                        pos: reset_pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert_eq!(app.track_scope, TrackScope::Overall);
    }
}
