//! Annotations live outside the observed packet stream. A bookmark records a
//! user clock instant, not a synthetic frame, protocol fact, or inferred event.
use super::*;
pub(super) fn open(path: &Path, session: &mut Session) -> Vec<u64> {
    let annotations = crate::recording_marks::open(path);
    session.restore_kernel_counter(annotations.kernel_dropped);
    annotations.markers_ns
}

const MAX_UI_MARKS: usize = 1024;
const MARK_DEDUP_NS: u64 = 1_000_000;
const MARK_ACCENT: Color32 = Color32::from_rgb(114, 71, 169);

fn numeric_font(ui: &egui::Ui, size: f32) -> egui::FontId {
    if ui.fonts(|f| f.families().contains(&theme::numeric_family())) {
        theme::numeric(size)
    } else {
        egui::FontId::proportional(size)
    }
}

impl Analyzer {
    pub(super) fn can_add_bookmark(&self) -> bool {
        self.clock_origin().is_some() && self.timeline_duration() > 0.0
    }

    pub(super) fn can_show_bookmarks_menu(&self) -> bool {
        self.can_add_bookmark() || !self.markers_ns.is_empty()
    }

    pub(super) fn bookmarks_button_label(&self, ctx: &egui::Context) -> String {
        let lang = crate::i18n::current(ctx);
        if self.markers_ns.is_empty() {
            crate::i18n::t(lang, "Bookmark", "标记").to_owned()
        } else if lang.is_en() {
            format!("Bookmark ({})", self.markers_ns.len())
        } else {
            format!("标记 ({})", self.markers_ns.len())
        }
    }

    /// Exact width reserved for the split bookmark button (`[🔖 Bookmark | ⌄]`).
    pub(super) fn bookmarks_button_width(&self, ui: &egui::Ui) -> f32 {
        let label = self.bookmarks_button_label(ui.ctx());
        let text_w = theme::metrics::Size::Regular.text_width(ui, &label);
        // 8pt left pad + 9pt ribbon + 6pt gap + label + 8pt right pad + 1pt divider + 20pt chevron zone.
        (8.0 + 9.0 + 6.0 + text_w + 8.0 + 1.0 + 20.0).ceil()
    }

    #[cfg(target_os = "macos")]
    fn resident_session_for_bookmarks(&self) -> Option<String> {
        let session = self
            .viewport_provider
            .as_ref()
            .filter(|p| p.is_active_recording())
            .map(|p| p.source.session.as_str())?;
        let client = self.capture.companion.as_ref()?;
        if !client.detached() && client.session() == Some(session) {
            Some(session.to_owned())
        } else {
            None
        }
    }

    fn bookmark_insert_ns(&mut self, ns: u64, ctx: &egui::Context) -> bool {
        let lang = crate::i18n::current(ctx);
        if self.markers_ns.len() >= MAX_UI_MARKS {
            theme::push_toast(
                ctx,
                theme::ToastKind::Warning,
                crate::i18n::t(
                    lang,
                    "Bookmark limit reached (1,024)",
                    "标记已达上限（1,024 条）",
                ),
            );
            return false;
        }
        if self
            .markers_ns
            .iter()
            .any(|&existing| existing.abs_diff(ns) < MARK_DEDUP_NS)
        {
            theme::push_toast(
                ctx,
                theme::ToastKind::Info,
                crate::i18n::t(
                    lang,
                    "A bookmark already exists near this timestamp",
                    "该时刻附近已有标记",
                ),
            );
            return false;
        }
        let pos = self.markers_ns.partition_point(|&t| t < ns);
        self.markers_ns.insert(pos, ns);
        if let Some(clock) = crate::capture_clock::format_local(Some(ns as i128), 3, false) {
            theme::push_toast(
                ctx,
                theme::ToastKind::Info,
                if lang.is_en() {
                    format!("Added bookmark #{} · {clock}", pos + 1)
                } else {
                    format!("已添加标记 #{} · {clock}", pos + 1)
                },
            );
        }
        ctx.request_repaint();
        true
    }

    pub(super) fn add_bookmark_at_time(&mut self, ctx: &egui::Context, rel_seconds: f64) {
        let Some(origin) = self.clock_origin() else {
            theme::push_toast(
                ctx,
                theme::ToastKind::Warning,
                crate::i18n::tr(
                    ctx,
                    "Current source lacks valid timestamps; cannot add bookmark",
                    "当前数据源缺少有效时间戳，无法添加标记",
                ),
            );
            return;
        };
        let target_i128 = origin.saturating_add((rel_seconds * 1e9).round() as i128);
        let Ok(ns) = u64::try_from(target_i128) else {
            return;
        };
        let inserted = self.bookmark_insert_ns(ns, ctx);
        #[cfg(target_os = "macos")]
        if inserted {
            if let Some(session) = self.resident_session_for_bookmarks() {
                let res = self
                    .capture
                    .companion
                    .as_mut()
                    .map(|client| client.mark_at(session, ns));
                if let Some(Err(e)) = res {
                    self.status = e;
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = inserted;
    }

    pub(super) fn add_bookmark_at_current(&mut self, ctx: &egui::Context) {
        if !self.can_add_bookmark() {
            if self.clock_origin().is_none() {
                theme::push_toast(
                    ctx,
                    theme::ToastKind::Warning,
                    crate::i18n::tr(
                        ctx,
                        "Current source lacks valid timestamps; cannot add bookmark",
                        "当前数据源缺少有效时间戳，无法添加标记",
                    ),
                );
            }
            return;
        }
        #[cfg(target_os = "macos")]
        if self.paged_live_follow()
            && self
                .viewport_provider
                .as_ref()
                .is_some_and(|p| p.is_active_recording())
            && self
                .capture
                .companion
                .as_ref()
                .is_some_and(|v| v.phase() == platform::CapturePhase::Capturing)
        {
            match self.capture.companion.as_ref().unwrap().mark() {
                Ok(()) => {
                    theme::push_toast(
                        ctx,
                        theme::ToastKind::Success,
                        crate::i18n::tr(ctx, "Bookmark added", "已添加标记"),
                    );
                }
                Err(e) => {
                    self.status = e;
                }
            }
            ctx.request_repaint();
            return;
        }
        let target = if self.replay_active {
            self.playhead
        } else if self.follow_live {
            self.captured_latest_endpoint()
                .unwrap_or_else(|| self.timeline_duration())
        } else if let Some((a, b)) = self.selection {
            (a + b) * 0.5
        } else {
            ((self.view.0 + self.view.1) * 0.5)
                .clamp(self.timeline_support_start(), self.timeline_duration())
        };
        self.add_bookmark_at_time(ctx, target);
    }

    pub(super) fn jump_to_bookmark(&mut self, ns: u64, ctx: &egui::Context) {
        let Some(origin) = self.clock_origin() else {
            return;
        };
        let at = (i128::from(ns) - origin) as f64 / 1e9;
        let half = (self.view.1 - self.view.0).max(navigation::MIN_SPAN) / 2.;
        let min_bound = self.timeline_support_start();
        let end = self
            .viewport_provider
            .as_ref()
            .map(|p| p.bounds.duration_seconds())
            .unwrap_or_else(|| {
                self.session
                    .time_bounds(self.session.active_section)
                    .map_or(0., |b| b.1)
            });
        self.previous_view = Some(self.view);
        if let Some((a, b)) = self.selection {
            let (lo, hi) = (a.min(b), a.max(b));
            if !(lo..=hi).contains(&at) {
                self.selection = None;
            }
        }
        if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
            provider.clear_step();
        }
        self.follow_live = false;
        self.live_frame = None;
        self.overview_context = None;
        self.replay_active = false;
        self.replay_cursor = None;
        self.focused_selection = None;
        self.magnetic_live_ready = false;
        self.magnetic_pan_overscroll = 0.0;
        let max_bound = end.max(min_bound + navigation::MIN_SPAN);
        self.view = navigation::pan_in((at - half, at + half), 0.0, (min_bound, max_bound));
        self.playing = false;
        if self.viewport_provider.is_none() {
            self.rebuild_filter();
        }
        ctx.request_repaint();
    }

    pub(super) fn bookmarks_menu(&mut self, ui: &mut egui::Ui) {
        if !self.can_show_bookmarks_menu() {
            return;
        }
        let lang = crate::i18n::current(ui.ctx());
        let can_mark = self.can_add_bookmark();
        let origin = self.clock_origin();
        let button_label = self.bookmarks_button_label(ui.ctx());
        let width = self.bookmarks_button_width(ui);
        let (rect, outer_resp) =
            ui.allocate_exact_size(egui::vec2(width, theme::CONTROL_HEIGHT), egui::Sense::hover());
        let chevron_w = 20.0_f32;
        let split_x = (rect.right() - chevron_w - 1.0).max(rect.left() + 24.0);
        let primary_rect = Rect::from_min_max(rect.min, egui::pos2(split_x, rect.bottom()));
        let chevron_rect = Rect::from_min_max(egui::pos2(split_x + 1.0, rect.top()), rect.max);

        let primary_resp = ui.interact(
            primary_rect,
            outer_resp.id.with("mark"),
            egui::Sense::click(),
        );
        let chevron_resp = ui.interact(
            chevron_rect,
            outer_resp.id.with("menu"),
            egui::Sense::click(),
        );
        let popup_id = outer_resp.id.with("bookmarks-popup");
        let popup_open = ui.memory(|m| m.is_popup_open(popup_id));
        let context_open =
            primary_resp.context_menu_opened() || chevron_resp.context_menu_opened();
        let menu_open = popup_open || context_open;
        let primary_hovered = primary_resp.hovered();
        let chevron_hovered = chevron_resp.hovered();
        let primary_pressed = primary_resp.is_pointer_button_down_on();
        let chevron_pressed = chevron_resp.is_pointer_button_down_on();

        primary_resp.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), &button_label)
        });
        chevron_resp.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::Button,
                ui.is_enabled(),
                menu_open,
                crate::i18n::t(lang, "Bookmark list", "标记列表"),
            )
        });

        if ui.is_rect_visible(rect) {
            let p = ui.painter();
            let border = if menu_open || primary_pressed || chevron_pressed {
                theme::with_alpha(theme::ACCENT, 150)
            } else if primary_hovered || chevron_hovered {
                Color32::from_rgb(198, 206, 218)
            } else {
                theme::HAIRLINE
            };
            p.rect(
                rect,
                egui::CornerRadius::same(theme::controls::RADIUS),
                theme::CANVAS,
                egui::Stroke::new(1.0_f32, border),
                egui::StrokeKind::Inside,
            );
            if primary_hovered || primary_pressed {
                p.rect_filled(
                    primary_rect.shrink2(egui::vec2(1.0, 1.0)),
                    egui::CornerRadius {
                        nw: theme::controls::RADIUS - 1,
                        sw: theme::controls::RADIUS - 1,
                        ne: 0,
                        se: 0,
                    },
                    if primary_pressed {
                        theme::SELECTION
                    } else {
                        theme::ROLL_OVER
                    },
                );
            }
            if chevron_hovered || chevron_pressed || menu_open {
                p.rect_filled(
                    chevron_rect.shrink2(egui::vec2(1.0, 1.0)),
                    egui::CornerRadius {
                        nw: 0,
                        sw: 0,
                        ne: theme::controls::RADIUS - 1,
                        se: theme::controls::RADIUS - 1,
                    },
                    if menu_open || chevron_pressed {
                        theme::SELECTION
                    } else {
                        theme::ROLL_OVER
                    },
                );
            }
            p.vline(
                split_x + 0.5,
                (rect.center().y - 7.0)..=(rect.center().y + 7.0),
                egui::Stroke::new(1.0_f32, theme::HAIRLINE),
            );
            if primary_resp.has_focus() {
                theme::focus(p, primary_rect);
            }
            if chevron_resp.has_focus() {
                theme::focus(p, chevron_rect);
            }

            // Leading vector bookmark ribbon icon (filled purple when marks exist).
            let has_marks = !self.markers_ns.is_empty();
            let ribbon_x = rect.left() + 8.0;
            let ribbon_top = rect.center().y - 6.0;
            let ribbon_w = 9.0;
            let ribbon_h = 12.0;
            let ribbon_pts = vec![
                egui::pos2(ribbon_x, ribbon_top),
                egui::pos2(ribbon_x + ribbon_w, ribbon_top),
                egui::pos2(ribbon_x + ribbon_w, ribbon_top + ribbon_h),
                egui::pos2(ribbon_x + ribbon_w * 0.5, ribbon_top + ribbon_h - 3.2),
                egui::pos2(ribbon_x, ribbon_top + ribbon_h),
            ];
            if has_marks {
                p.add(egui::Shape::convex_polygon(
                    ribbon_pts[..4].to_vec(),
                    MARK_ACCENT,
                    egui::Stroke::NONE,
                ));
                p.add(egui::Shape::convex_polygon(
                    vec![ribbon_pts[0], ribbon_pts[3], ribbon_pts[4]],
                    MARK_ACCENT,
                    egui::Stroke::NONE,
                ));
            } else {
                let stroke_color = if !can_mark {
                    theme::MUTED
                } else if primary_hovered || menu_open {
                    theme::ACCENT_STRONG
                } else {
                    theme::INK
                };
                p.add(egui::Shape::closed_line(
                    ribbon_pts,
                    egui::Stroke::new(1.2_f32, stroke_color),
                ));
            }

            // Primary segment label text.
            let text_color = if !can_mark {
                theme::MUTED
            } else if primary_hovered || primary_pressed {
                theme::ACCENT_STRONG
            } else {
                theme::INK
            };
            let text_left = ribbon_x + ribbon_w + 6.0;
            let text_rect = Rect::from_min_max(
                egui::pos2(text_left, rect.top()),
                egui::pos2((split_x - 4.0).max(text_left), rect.bottom()),
            );
            theme::line(
                p,
                text_rect,
                &button_label,
                egui::FontId::proportional(theme::CONTROL_TEXT_SIZE),
                text_color,
                egui::Align::Min,
            );

            // Trailing chevron for bookmark list menu.
            let chevron_color = if menu_open || chevron_hovered {
                theme::ACCENT_STRONG
            } else {
                theme::MUTED
            };
            theme::controls::chevron(ui, chevron_rect, chevron_color, menu_open);
        }

        let mut chosen = None;
        let mut remove_idx: Option<usize> = None;
        let mut add_now = false;
        let mut clear_all = false;
        let mut close_split_popup = false;
        if primary_resp.clicked() {
            if popup_open {
                ui.memory_mut(|m| m.close_popup());
            }
            if can_mark {
                add_now = true;
            } else {
                theme::push_toast(
                    ui.ctx(),
                    theme::ToastKind::Info,
                    crate::i18n::t(
                        lang,
                        "Cannot add new bookmarks right now; click ⌄ or right-click to manage existing bookmarks",
                        "当前不可新增标记，请点击 ⌄ 或右键管理已有标记",
                    ),
                );
            }
        }
        if chevron_resp.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup_id));
        }
        let primary_tooltip = if can_mark {
            crate::i18n::t(
                lang,
                "Click to bookmark current instant (M) · Click ⌄ or right-click for bookmark list",
                "点击立即标记当前时刻 (M) · 点击 ⌄ 或右键管理标记列表",
            )
        } else {
            crate::i18n::t(
                lang,
                "Cannot add bookmarks right now · Click ⌄ or right-click for bookmark list",
                "当前不可新增标记 · 点击 ⌄ 或右键管理标记列表",
            )
        };
        let chevron_tooltip = crate::i18n::t(
            lang,
            "Open bookmark list (jump, remove, clear)",
            "展开标记列表（跳转、删除、清空）",
        );

        let markers_snapshot = &self.markers_ns;
        let mut render_menu_body = |ui: &mut egui::Ui, is_popup: bool| {
            ui.set_min_width(276.0);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            theme::controls::compact_row(ui);
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.horizontal(|ui| {
                let add_clicked = ui
                    .scope(|ui| {
                        let widgets = &mut ui.visuals_mut().widgets;
                        widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
                        widgets.inactive.bg_stroke = Stroke::NONE;
                        widgets.hovered.weak_bg_fill = theme::SELECTION;
                        widgets.hovered.bg_stroke = Stroke::NONE;
                        widgets.active.weak_bg_fill = theme::SELECTION;
                        widgets.active.bg_stroke = Stroke::NONE;
                        let label = egui::RichText::new(crate::i18n::t(
                            lang,
                            "Bookmark Now (M)",
                            "标记当前时刻 (M)",
                        ))
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(if can_mark {
                            theme::ACCENT_STRONG
                        } else {
                            theme::MUTED
                        });
                        let label = if can_mark { label.strong() } else { label };
                        ui.add_enabled(can_mark, theme::controls::menu_item(label))
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Bookmark live edge or window center; you can also right-click the timeline",
                                "记录当前实时最新点或视窗中心时刻，也可在时间轴右键打标",
                            ))
                            .clicked()
                    })
                    .inner;
                if add_clicked {
                    add_now = true;
                    if is_popup {
                        close_split_popup = true;
                    } else {
                        ui.close_menu();
                    }
                }
                if !markers_snapshot.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let clear_clicked = ui
                            .scope(|ui| {
                                let widgets = &mut ui.visuals_mut().widgets;
                                widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
                                widgets.inactive.bg_stroke = Stroke::NONE;
                                widgets.hovered.weak_bg_fill = theme::ERROR_SURFACE;
                                widgets.hovered.bg_stroke =
                                    Stroke::new(1.0_f32, theme::with_alpha(theme::ERROR, 80));
                                widgets.hovered.fg_stroke.color = theme::ERROR;
                                widgets.active.weak_bg_fill = theme::ERROR_SURFACE;
                                widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ERROR);
                                widgets.active.fg_stroke.color = theme::ERROR;
                                ui.add(theme::compact_button(
                                    egui::RichText::new(crate::i18n::t(lang, "Clear", "清空"))
                                        .size(theme::CAPTION_TEXT_SIZE)
                                        .color(theme::MUTED),
                                ))
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Clear all bookmarks in this session",
                                    "清除当前会话的所有时间标记",
                                ))
                                .clicked()
                            })
                            .inner;
                        if clear_clicked {
                            clear_all = true;
                            if is_popup {
                                close_split_popup = true;
                            } else {
                                ui.close_menu();
                            }
                        }
                    });
                }
            });
            ui.add_space(2.0);
            if markers_snapshot.is_empty() {
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .stroke(Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
                    .corner_radius(8.0)
                    .inner_margin(egui::Margin::symmetric(10, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().max(1.0));
                        ui.label(
                            egui::RichText::new(crate::i18n::t(
                                lang,
                                "No bookmarks yet",
                                "暂无标记",
                            ))
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::INK)
                            .strong(),
                        );
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(crate::i18n::t(
                                    lang,
                                    "Click Bookmark, press M, or right-click timeline to add",
                                    "点击「标记」、按 M 或右键时间轴添加",
                                ))
                                .size(12.0)
                                .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                    });
            } else {
                egui::Frame::new()
                    .fill(theme::CANVAS)
                    .stroke(Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
                    .corner_radius(10.0)
                    .inner_margin(egui::Margin::symmetric(4, 4))
                    .show(ui, |ui| {
                        const BOOKMARK_ROW_HEIGHT: f32 = 30.0;
                        let total = markers_snapshot.len();
                        let desired_h = (total as f32 * BOOKMARK_ROW_HEIGHT).min(280.0);
                        ui.spacing_mut().item_spacing.y = 0.0;
                        egui::ScrollArea::vertical()
                            .id_salt("bookmarks-context-list")
                            .min_scrolled_height(desired_h)
                            .max_height(280.)
                            .auto_shrink([false, true])
                            .show_rows(ui, BOOKMARK_ROW_HEIGHT, total, |ui, range| {
                                ui.set_min_width(260.0);
                                for vis_idx in range {
                                    let idx = total - 1 - vis_idx;
                                    let time = markers_snapshot[idx];
                                    let row_w = ui.available_width().max(240.0);
                                    let (slot_rect, _) = ui.allocate_exact_size(
                                        egui::vec2(row_w, BOOKMARK_ROW_HEIGHT),
                                        egui::Sense::hover(),
                                    );
                                    if vis_idx > 0 && ui.is_rect_visible(slot_rect) {
                                        ui.painter().hline(
                                            (slot_rect.left() + 8.0)..=(slot_rect.right() - 8.0),
                                            slot_rect.top() + 0.5,
                                            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
                                        );
                                    }
                                    let row_rect = Rect::from_min_max(
                                        egui::pos2(slot_rect.left(), slot_rect.top() + 2.0),
                                        slot_rect.max,
                                    );
                                    let del_size = egui::vec2(22.0, 22.0);
                                    let del_rect = Rect::from_center_size(
                                        egui::pos2(
                                            row_rect.right() - 13.0,
                                            row_rect.center().y,
                                        ),
                                        del_size,
                                    );
                                    let jump_rect = Rect::from_min_max(
                                        row_rect.min,
                                        egui::pos2(
                                            (del_rect.left() - 4.0).max(row_rect.left()),
                                            row_rect.bottom(),
                                        ),
                                    );
                                    let jump_resp = ui.interact(
                                        jump_rect,
                                        ui.id().with(("bookmark-row-jump", idx, time)),
                                        egui::Sense::click(),
                                    );
                                    let del_resp = ui.interact(
                                        del_rect,
                                        ui.id().with(("bookmark-row-del", idx, time)),
                                        egui::Sense::click(),
                                    );
                                    if ui.is_rect_visible(row_rect) {
                                        let clock = crate::capture_clock::format_local(
                                            Some(time as i128),
                                            3,
                                            false,
                                        )
                                        .unwrap_or_else(|| "—".to_owned());
                                        let rel = origin
                                            .map(|orig| {
                                                ((i128::from(time) - orig) as f64 / 1e9)
                                                    .max(0.0)
                                            })
                                            .map(|sec| {
                                                format!(
                                                    "+{}",
                                                    super::format_duration_localized(lang, sec)
                                                )
                                            });
                                        let p = ui.painter();
                                        if jump_resp.hovered() {
                                            p.rect_filled(
                                                jump_rect,
                                                f32::from(theme::controls::RADIUS),
                                                theme::SELECTION,
                                            );
                                        }
                                        if jump_resp.has_focus() {
                                            theme::focus(p, jump_rect);
                                        }
                                        p.circle_filled(
                                            egui::pos2(
                                                jump_rect.left() + 10.0,
                                                jump_rect.center().y,
                                            ),
                                            2.6,
                                            MARK_ACCENT,
                                        );
                                        let rel_w = if let Some(rel_text) = &rel {
                                            let font = numeric_font(ui, 11.5);
                                            let galley = p.layout_no_wrap(
                                                rel_text.clone(),
                                                font,
                                                theme::MUTED,
                                            );
                                            let w = galley.size().x;
                                            let rel_rect = Rect::from_min_max(
                                                egui::pos2(
                                                    (jump_rect.right() - w - 8.0)
                                                        .max(jump_rect.left() + 20.0),
                                                    jump_rect.top(),
                                                ),
                                                egui::pos2(
                                                    jump_rect.right() - 6.0,
                                                    jump_rect.bottom(),
                                                ),
                                            );
                                            let pos = Pos2::new(
                                                (rel_rect.right() - w).max(rel_rect.left()),
                                                rel_rect.center().y - galley.size().y * 0.5,
                                            );
                                            p.with_clip_rect(rel_rect).galley(
                                                pos,
                                                galley,
                                                theme::MUTED,
                                            );
                                            w + 14.0
                                        } else {
                                            6.0
                                        };
                                        let main_rect = Rect::from_min_max(
                                            egui::pos2(
                                                jump_rect.left() + 19.0,
                                                jump_rect.top(),
                                            ),
                                            egui::pos2(
                                                (jump_rect.right() - rel_w)
                                                    .max(jump_rect.left() + 19.0),
                                                jump_rect.bottom(),
                                            ),
                                        );
                                        let primary = format!("#{:<2}  {clock}", idx + 1);
                                        theme::line(
                                            p,
                                            main_rect,
                                            &primary,
                                            numeric_font(ui, theme::CAPTION_TEXT_SIZE),
                                            if jump_resp.hovered() {
                                                theme::ACCENT_STRONG
                                            } else {
                                                theme::INK
                                            },
                                            egui::Align::Min,
                                        );
                                        if del_resp.hovered() {
                                            p.rect_filled(
                                                del_rect,
                                                f32::from(theme::controls::RADIUS),
                                                theme::ERROR_SURFACE,
                                            );
                                        }
                                        theme::line(
                                            p,
                                            del_rect,
                                            "×",
                                            egui::FontId::proportional(
                                                theme::CAPTION_TEXT_SIZE,
                                            ),
                                            if del_resp.hovered() {
                                                theme::ERROR
                                            } else {
                                                theme::MUTED
                                            },
                                            egui::Align::Center,
                                        );
                                    }
                                    if jump_resp
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text(crate::i18n::t(
                                            lang,
                                            "Click to center timeline on this bookmark",
                                            "点击将时间轴居中定位到此标记",
                                        ))
                                        .clicked()
                                    {
                                        chosen = Some(time);
                                        if is_popup {
                                            close_split_popup = true;
                                        } else {
                                            ui.close_menu();
                                        }
                                    }
                                    if del_resp
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text(crate::i18n::t(
                                            lang,
                                            "Delete this bookmark",
                                            "删除这条标记",
                                        ))
                                        .clicked()
                                    {
                                        remove_idx = Some(idx);
                                    }
                                }
                            });
                    });
            }
        };

        primary_resp
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(primary_tooltip)
            .context_menu(|ui| render_menu_body(ui, false));
        let chevron_resp = chevron_resp
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(chevron_tooltip);
        chevron_resp.context_menu(|ui| render_menu_body(ui, false));
        if ui.memory(|m| m.is_popup_open(popup_id)) {
            let screen = ui.input(|i| i.screen_rect());
            let placement = if screen.bottom() - rect.bottom() >= 220.0
                || screen.bottom() - rect.bottom() >= rect.top() - screen.top()
            {
                egui::AboveOrBelow::Below
            } else {
                egui::AboveOrBelow::Above
            };
            let popup_w = 276.0_f32.min((screen.width() - 24.0).max(180.0));
            egui::popup::popup_above_or_below_widget(
                ui,
                popup_id,
                &chevron_resp,
                placement,
                egui::popup::PopupCloseBehavior::CloseOnClickOutside,
                |ui| {
                    ui.set_width(popup_w);
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        render_menu_body(ui, true);
                    });
                },
            );
            if close_split_popup {
                ui.memory_mut(|m| m.close_popup());
            }
        }
        if add_now {
            self.add_bookmark_at_current(ui.ctx());
        } else if clear_all {
            self.markers_ns.clear();
            #[cfg(target_os = "macos")]
            if let Some(session) = self.resident_session_for_bookmarks() {
                let res = self
                    .capture
                    .companion
                    .as_mut()
                    .map(|client| client.clear_marks(session));
                if let Some(Err(e)) = res {
                    self.status = e;
                }
            }
            theme::push_toast(
                ui.ctx(),
                theme::ToastKind::Info,
                crate::i18n::t(lang, "Cleared all bookmarks", "已清空全部标记"),
            );
            ui.ctx().request_repaint();
        } else if let Some(idx) = remove_idx {
            if idx < self.markers_ns.len() {
                let removed = self.markers_ns.remove(idx);
                #[cfg(target_os = "macos")]
                if let Some(session) = self.resident_session_for_bookmarks() {
                    let res = self
                        .capture
                        .companion
                        .as_mut()
                        .map(|client| client.remove_mark(session, removed));
                    if let Some(Err(e)) = res {
                        self.status = e;
                    }
                }
                #[cfg(not(target_os = "macos"))]
                let _ = removed;
                ui.ctx().request_repaint();
            }
        }
        if let Some(ns) = chosen {
            self.jump_to_bookmark(ns, ui.ctx());
        }
    }

    pub(super) fn draw_bookmarks(
        &mut self,
        ui: &mut egui::Ui,
        rect: Rect,
        range: (f64, f64),
        overview: bool,
    ) {
        if self.markers_ns.is_empty() || range.1 <= range.0 {
            return;
        }
        let Some(origin) = self.clock_origin() else {
            return;
        };
        let painter = ui.painter_at(rect);
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        let mut prev = f32::NEG_INFINITY;
        let mut clicked_ns = None;
        for (idx, &ns) in self.markers_ns.iter().enumerate() {
            let time = (i128::from(ns) - origin) as f64 / 1e9;
            if !(range.0..=range.1).contains(&time) {
                continue;
            }
            let x = super::pixel_edge(
                rect.left() + (((time - range.0) / (range.1 - range.0)) as f32) * rect.width(),
                ppp,
            ) + 0.5 / ppp;
            if (x - prev).abs() < 2.5 {
                continue;
            }
            prev = x;
            let y = rect.top() + 1.;
            let width = if overview { 2.5 } else { 4. };
            let mut hovered = false;
            if !overview {
                let hit = Rect::from_min_max(
                    Pos2::new(x - 6.0, rect.top()),
                    Pos2::new(x + 6.0, (y + width * 1.6 + 4.0).min(rect.bottom())),
                );
                let resp = ui.interact(
                    hit,
                    ui.id().with(("bookmark-pin", idx, ns)),
                    egui::Sense::click(),
                );
                hovered = resp.hovered();
                if hovered {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                let resp = resp.on_hover_ui(|ui| {
                    let lang = crate::i18n::current(ui.ctx());
                    let tip = crate::capture_clock::format_local(Some(ns as i128), 3, false)
                        .map(|clock| {
                            if lang.is_en() {
                                format!("Bookmark #{} · {clock} (click to center)", idx + 1)
                            } else {
                                format!("标记 #{} · {clock}（点击居中定位）", idx + 1)
                            }
                        })
                        .unwrap_or_else(|| {
                            if lang.is_en() {
                                format!("Bookmark #{} (click to center)", idx + 1)
                            } else {
                                format!("标记 #{}（点击居中定位）", idx + 1)
                            }
                        });
                    ui.label(tip);
                });
                if resp.clicked() {
                    clicked_ns = Some(ns);
                }
            }
            if !overview {
                painter.vline(
                    x,
                    (y + width * 1.6)..=rect.bottom(),
                    Stroke::new(
                        if hovered { 1.4_f32 } else { 1.0_f32 },
                        MARK_ACCENT.gamma_multiply(if hovered { 0.82 } else { 0.42 }),
                    ),
                );
                if hovered {
                    painter.circle_filled(
                        Pos2::new(x, y + width * 0.6),
                        width + 2.5,
                        theme::with_alpha(MARK_ACCENT, 48),
                    );
                }
            }
            painter.add(egui::Shape::convex_polygon(
                vec![
                    Pos2::new(x - width, y),
                    Pos2::new(x + width, y),
                    Pos2::new(x, y + width * 1.6),
                ],
                MARK_ACCENT,
                Stroke::NONE,
            ));
        }
        if let Some(ns) = clicked_ns {
            self.jump_to_bookmark(ns, ui.ctx());
        }
    }
}
