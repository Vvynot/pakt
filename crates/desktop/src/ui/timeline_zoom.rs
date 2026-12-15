//! One input path for the zoom rail, the two step buttons and duration editing.
use super::*;
use eframe::egui::emath::GuiRounding;

const RAIL_MIN: f32 = 36.;
const RAIL_MAX: f32 = 104.;
const STEP_WIDTH: f32 = theme::COMPACT_HEIGHT;
const STEP_GAP: f32 = 1.;
const DIVIDER_W: f32 = 5.;

fn zoom_rail_scroll_factor(dy: f32) -> Option<f64> {
    (dy.is_finite() && dy.abs() > 0.1).then(|| (-f64::from(dy) * 0.008).exp().clamp(0.75, 1.35))
}

/// Compact the slider before hiding the passive count. The digit count,
/// selection and edit state are deliberately absent from the width inputs.
pub(super) struct ZoomLayout {
    pub(super) totals: bool,
    duration: f32,
    rail: f32,
    width: f32,
}
impl ZoomLayout {
    pub(super) fn fit(ui: &egui::Ui, available: f32, totals: f32) -> Self {
        let duration = theme::control_width(
            ui,
            crate::i18n::tr(ui.ctx(), "Window 88.8 h", "视窗 88.8 小时"),
        )
        .max(92.);
        let fixed = duration + 2. * STEP_WIDTH + 4. * STEP_GAP + DIVIDER_W + 4.;
        let room = available - fixed;
        let show = room >= totals + RAIL_MIN;
        let rail = (room - if show { totals } else { 0. }).clamp(RAIL_MIN, RAIL_MAX);
        Self {
            totals: show,
            duration,
            rail,
            width: fixed + rail,
        }
    }
}

impl Analyzer {
    pub(super) fn timeline_zoom_controls(&mut self, ui: &mut egui::Ui, layout: ZoomLayout) {
        let min_span = if self.follow_live {
            navigation::LIVE_MIN_SPAN
        } else {
            navigation::INTERACTIVE_MIN_SPAN
        };
        let lang = crate::i18n::current(ui.ctx());
        let span = (self.view.1 - self.view.0).max(min_span);
        let max_span = self.zoom_max_span().max(span);
        let caption_text = format!(
            "{} {}",
            crate::i18n::t(lang, "Window", "视窗"),
            format_duration_localized(lang, span)
        );
        let ZoomLayout {
            duration: duration_slot_width,
            rail: rail_width,
            width: group_width,
            ..
        } = layout;
        // Cohesive zoom + window capsule: keeps `−`, log rail, `+`, and editable
        // window span visually bound as one unified time-scale control.
        let capsule_rect = Rect::from_min_size(
            ui.cursor().min,
            egui::vec2(group_width, theme::CONTROL_HEIGHT),
        );
        let editing_span = self.view_span_draft.is_some();
        let capsule_border = if editing_span {
            if self.view_span_error {
                theme::ERROR
            } else {
                theme::ACCENT
            }
        } else {
            theme::HAIRLINE
        };
        ui.painter().rect(
            capsule_rect,
            egui::CornerRadius::same(theme::controls::RADIUS),
            theme::CANVAS,
            Stroke::new(1.0_f32, capsule_border),
            egui::StrokeKind::Inside,
        );
        ui.allocate_ui_with_layout(
            egui::vec2(group_width, theme::CONTROL_HEIGHT),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.x = STEP_GAP;
                ui.add_space(2.0);
                let minus = theme::controls::step_button(
                    ui,
                    "−",
                    crate::i18n::t(
                        lang,
                        "Zoom out (widen time range; double-click for full view)",
                        "拉远（扩大时间范围，双击看全景）",
                    ),
                );
                if minus.double_clicked() {
                    let target = if self.follow_live {
                        self.live_window_seconds
                    } else {
                        max_span
                    };
                    self.set_view_span(target, ZoomAnchor::CenterOrLive);
                } else if minus.clicked() {
                    let target = (span * 1.25).min(max_span);
                    self.set_view_span(target, ZoomAnchor::CenterOrLive);
                }

                // Custom-painted logarithmic zoom rail (left: max_span / 全景, right: MIN_SPAN / 放大).
                let (rail_rect, rail_resp) = ui.allocate_exact_size(
                    Vec2::new(rail_width, theme::CONTROL_HEIGHT),
                    egui::Sense::click_and_drag(),
                );
                let pad_x = 7.0_f32;
                let track_left = rail_rect.left() + pad_x;
                let track_right = (rail_rect.right() - pad_x).max(track_left + 1.0);
                let track_w = track_right - track_left;
                let cy = rail_rect.center().y.round_to_pixels(ui.pixels_per_point());

                if rail_resp.double_clicked() {
                    let target = if self.follow_live {
                        self.live_window_seconds
                    } else {
                        max_span
                    };
                    self.set_view_span(target, ZoomAnchor::CenterOrLive);
                } else if rail_resp.clicked() || rail_resp.dragged() {
                    if let Some(pointer) = rail_resp.interact_pointer_pos() {
                        let t = f64::from(((pointer.x - track_left) / track_w).clamp(0.0, 1.0));
                        let target = zoom_t_to_span(t, min_span, max_span);
                        self.set_view_span(target, ZoomAnchor::CenterOrLive);
                    }
                } else if rail_resp.hovered() {
                    let dy = ui.input(|i| i.raw_scroll_delta.y);
                    if let Some(factor) = zoom_rail_scroll_factor(dy) {
                        let target = (span * factor).clamp(min_span, max_span);
                        self.set_view_span(target, ZoomAnchor::CenterOrLive);
                    }
                }

                let current_span = (self.view.1 - self.view.0).max(min_span);
                let current_max = self.zoom_max_span().max(current_span);
                let t = span_to_zoom_t(current_span, min_span, current_max) as f32;
                let thumb_x = track_left + t * track_w;

                let painter = ui.painter();
                let track_rect = Rect::from_min_max(
                    Pos2::new(track_left, cy - 1.5),
                    Pos2::new(track_right, cy + 1.5),
                );
                painter.rect_filled(track_rect, 1.5, theme::HAIRLINE);

                // Subtle decade tick marks along the logarithmic scale.
                let mut decade = 0.01_f64;
                while decade < current_max {
                    if decade > min_span * 1.01 {
                        let tick_t = span_to_zoom_t(decade, min_span, current_max) as f32;
                        let tx =
                            (track_left + tick_t * track_w).round_to_pixels(ui.pixels_per_point());
                        painter.vline(
                            tx,
                            (cy - 3.5)..=(cy + 3.5),
                            Stroke::new(1.0_f32, theme::with_alpha(theme::MUTED, 70)),
                        );
                    }
                    decade *= 10.0;
                }

                let filled_rect = Rect::from_min_max(
                    Pos2::new(track_left, cy - 1.5),
                    Pos2::new(thumb_x.max(track_left), cy + 1.5),
                );
                painter.rect_filled(filled_rect, 1.5, theme::ACCENT);

                let active = rail_resp.hovered() || rail_resp.dragged();
                let radius = if active { 6.0 } else { 5.0 };
                let thumb_center = Pos2::new(thumb_x, cy);
                painter.circle_filled(thumb_center, radius, theme::CANVAS);
                painter.circle_stroke(
                    thumb_center,
                    radius,
                    Stroke::new(
                        1.5_f32,
                        if active {
                            theme::ACCENT_STRONG
                        } else {
                            theme::ACCENT
                        },
                    ),
                );
                rail_resp
                    .on_hover_cursor(egui::CursorIcon::Grab)
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Zoom timeline window (left: full · right: zoom in)",
                        "缩放时间视窗（左：全景 · 右：放大）",
                    ));

                let plus = theme::controls::step_button(
                    ui,
                    "+",
                    crate::i18n::t(lang, "Zoom in (narrow time range)", "拉近（缩小时间范围）"),
                );
                if plus.clicked() {
                    self.set_view_span(span * 0.8, ZoomAnchor::CenterOrLive);
                }

                let (sep_rect, _) = ui.allocate_exact_size(
                    egui::vec2(DIVIDER_W, theme::CONTROL_HEIGHT),
                    egui::Sense::hover(),
                );
                ui.painter().vline(
                    sep_rect.center().x,
                    (sep_rect.center().y - 7.0)..=(sep_rect.center().y + 7.0),
                    Stroke::new(1.0_f32, theme::HAIRLINE),
                );
                // Click-to-edit inline duration input ("视窗 25.4 秒").
                if let Some(mut draft) = self.view_span_draft.take() {
                    let edit_id =
                        ui.make_persistent_id(("view-span-edit", self.session_generation));
                    let ime_active = crate::theme::ime_composition_active(ui.ctx(), edit_id);
                    let raw_enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let raw_escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
                    let enter_pressed = !ime_active && raw_enter;
                    let escape_pressed = !ime_active
                        && ui.memory(|m| m.had_focus_last_frame(edit_id))
                        && ui
                            .input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
                    let response = ui
                        .scope(|ui| {
                            if self.view_span_error {
                                ui.visuals_mut().selection.stroke =
                                    Stroke::new(1.25_f32, theme::ERROR);
                                ui.visuals_mut().widgets.inactive.bg_stroke =
                                    Stroke::new(1.25_f32, theme::ERROR);
                            }
                            ui.add_sized(
                                [duration_slot_width, theme::CONTROL_HEIGHT],
                                crate::theme::metrics::Size::Regular
                                    .field(&mut draft)
                                    .id(edit_id)
                                    .font(theme::numeric(theme::CONTROL_TEXT_SIZE))
                                    .hint_text(if self.follow_live {
                                        crate::i18n::t(lang, "e.g. 5s, 30s", "如 5s, 30s")
                                    } else {
                                        crate::i18n::t(lang, "e.g. 500ms, 15s", "如 500ms, 15s")
                                    }),
                            )
                        })
                        .inner;
                    if std::mem::take(&mut self.view_span_focus) {
                        response.request_focus();
                        if let Some(mut state) =
                            egui::text_edit::TextEditState::load(ui.ctx(), edit_id)
                        {
                            let len = draft.chars().count();
                            state
                                .cursor
                                .set_char_range(Some(egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(0),
                                    egui::text::CCursor::new(len),
                                )));
                            state.store(ui.ctx(), edit_id);
                        }
                    }
                    if response.changed() {
                        self.view_span_error = false;
                    }
                    if ime_active && (raw_enter || raw_escape) {
                        if raw_escape {
                            ui.input_mut(|i| {
                                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape);
                            });
                        }
                        if response.lost_focus() {
                            response.request_focus();
                        }
                        self.view_span_draft = Some(draft);
                    } else if escape_pressed {
                        self.view_span_error = false;
                        self.view_span_draft = None;
                    } else if response.lost_focus() && enter_pressed {
                        if let Some(seconds) = parse_duration_seconds(&draft) {
                            self.set_view_span(seconds, ZoomAnchor::CenterOrLive);
                            self.view_span_error = false;
                            self.view_span_draft = None;
                        } else {
                            self.view_span_error = true;
                            response.request_focus();
                            self.view_span_draft = Some(draft);
                        }
                    } else if response.lost_focus() {
                        if let Some(seconds) = parse_duration_seconds(&draft) {
                            self.set_view_span(seconds, ZoomAnchor::CenterOrLive);
                        }
                        self.view_span_error = false;
                        self.view_span_draft = None;
                    } else {
                        self.view_span_draft = Some(draft);
                    }
                } else {
                    let (chip_rect, chip_resp) = ui.allocate_exact_size(
                        Vec2::new(duration_slot_width, theme::CONTROL_HEIGHT),
                        egui::Sense::click(),
                    );
                    if chip_resp.is_pointer_button_down_on() || chip_resp.hovered() {
                        let fill = if chip_resp.is_pointer_button_down_on() {
                            theme::SELECTION
                        } else {
                            theme::ROLL_OVER
                        };
                        ui.painter().rect_filled(
                            chip_rect.shrink2(egui::vec2(1.0, 1.5)),
                            egui::CornerRadius {
                                nw: 3,
                                sw: 3,
                                ne: theme::controls::RADIUS - 1,
                                se: theme::controls::RADIUS - 1,
                            },
                            fill,
                        );
                    }
                    if chip_resp.has_focus() {
                        theme::focus(ui.painter(), chip_rect.shrink(0.5));
                    }
                    theme::line(
                        ui.painter(),
                        chip_rect.shrink2(egui::vec2(4., 0.)),
                        &caption_text,
                        theme::numeric(theme::CONTROL_TEXT_SIZE),
                        if chip_resp.hovered() {
                            theme::ACCENT_STRONG
                        } else {
                            theme::INK
                        },
                        egui::Align::Center,
                    );
                    let clock_tooltip = self.clock_span(
                        (self.view.0.max(self.timeline_support_start()), self.view.1),
                        6,
                        true,
                        " – ",
                    );
                    let duration_hint = if self.follow_live {
                        crate::i18n::t(
                            lang,
                            "Click to type live window span (min 2s, e.g. 5s, 30s, 2m)",
                            "点击直接输入实时视窗时长（最短 2 秒，如 5s、30s、2m）",
                        )
                    } else {
                        crate::i18n::t(
                            lang,
                            "Click to type window span (e.g. 500ms, 15s, 2m, 1h)",
                            "点击直接输入视窗时长（如 500ms、15s、2m、1h）",
                        )
                    };
                    let chip_resp = chip_resp
                        .on_hover_cursor(egui::CursorIcon::Text)
                        .on_hover_text(format!("{clock_tooltip}\n{duration_hint}"));
                    if chip_resp.clicked() {
                        self.view_span_draft = Some(format_duration_editable(span));
                        self.view_span_focus = true;
                        self.view_span_error = false;
                    }
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_133_zoom_rail_scroll_scales_proportionally_instead_of_slamming() {
        assert_eq!(zoom_rail_scroll_factor(0.0), None);
        assert_eq!(zoom_rail_scroll_factor(0.05), None);
        assert_eq!(zoom_rail_scroll_factor(f32::NAN), None);

        let gentle_in = zoom_rail_scroll_factor(1.0).unwrap();
        assert!(
            gentle_in > 0.98 && gentle_in < 1.0,
            "gentle momentum delta +1.0 must zoom smoothly (~0.992), not slam to 0.85: got {gentle_in}"
        );
        let gentle_out = zoom_rail_scroll_factor(-1.0).unwrap();
        assert!(
            gentle_out > 1.0 && gentle_out < 1.02,
            "gentle momentum delta -1.0 must zoom smoothly (~1.008), not slam to 1.18: got {gentle_out}"
        );

        assert!((zoom_rail_scroll_factor(1000.0).unwrap() - 0.75).abs() < 1e-12);
        assert!((zoom_rail_scroll_factor(-1000.0).unwrap() - 1.35).abs() < 1e-12);
    }

    #[test]
    fn build_133_duration_input_ime_composition_blocks_premature_commit_and_cancel() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.follow_live = false;
        app.view = (0.0, 20.0);
        app.view_span_draft = Some("5".to_owned());
        app.view_span_focus = true;

        let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 200.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let layout = ZoomLayout::fit(ui, 400.0, 80.0);
                        app.timeline_zoom_controls(ui, layout);
                    });
                },
            );
        };

        // Frame 1: acquire focus on the inline duration TextEdit.
        run(&mut app, vec![]);
        assert_eq!(app.view_span_draft.as_deref(), Some("5"));

        // Frame 2: IME preedit + Escape must NOT cancel the duration input.
        run(
            &mut app,
            vec![
                egui::Event::Ime(egui::ImeEvent::Preedit("miao".into())),
                egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        assert!(
            app.view_span_draft.is_some(),
            "Escape during IME preedit must keep duration draft open"
        );

        // Frame 3: IME Commit("秒") + Enter must NOT prematurely commit/close the input.
        run(
            &mut app,
            vec![
                egui::Event::Ime(egui::ImeEvent::Commit("秒".into())),
                egui::Event::Key {
                    key: egui::Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        assert!(
            app.view_span_draft.is_some(),
            "Enter accompanying IME Commit must keep duration draft open"
        );
        assert!(
            (app.view.1 - app.view.0 - 20.0).abs() < 1e-9,
            "IME Commit+Enter must not commit view span prematurely"
        );

        // Frame 4: subsequent plain Enter commits the duration and closes the draft.
        app.view_span_draft = Some("5s".to_owned());
        run(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(app.view_span_draft.is_none());
        assert!((app.view.1 - app.view.0 - 5.0).abs() < 1e-6);
    }
}
