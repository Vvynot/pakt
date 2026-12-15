//! The empty workspace never starts a recording or synthesizes traffic.
use super::*;
use egui::RichText;

impl Analyzer {
    pub(super) fn awaiting_input(&self) -> bool {
        let empty_source = if self.remote.open {
            self.workspace_remote && self.remote.needs_first_session()
        } else {
            matches!(self.viewed_source, ViewedSource::Ready)
        };
        empty_source
            && self.viewport_provider.is_none()
            && self.opened_index.is_none()
            && self.session.packets.is_empty()
            && !self.capture_busy()
            && !self.drawer_open
    }

    pub(super) fn interface_picker(&mut self, ui: &mut egui::Ui, id: &str, width: f32) {
        let lang = crate::i18n::current(ui.ctx());
        crate::theme::controls::combo(id)
            .width(width)
            .truncate()
            .selected_text(if self.capture.interface.is_empty() {
                crate::i18n::t(lang, "Select interface", "选择网卡")
            } else {
                &self.capture.interface
            })
            .show_ui(ui, |ui| {
                for interface in &self.capture.interfaces {
                    ui.selectable_value(&mut self.capture.interface, interface.clone(), interface);
                }
                if self.capture.interfaces.is_empty() {
                    ui.weak(crate::i18n::t(lang, "No interfaces found", "未发现网卡"));
                }
            });
    }

    fn remote_starter(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let lang = crate::i18n::current(&ctx);
        let configured = !self.remote.configured_host().is_empty();
        let heading = if configured {
            self.remote.active_profile_tag()
        } else {
            crate::i18n::t(lang, "Remote Capture", "远端采集")
        };
        ui.add(
            egui::Label::new(
                RichText::new(heading)
                    .color(theme::INK)
                    .size(22.)
                    .strong(),
            )
            .truncate(),
        )
            .on_hover_text(if configured {
                self.remote.configured_host()
            } else {
                "SSH"
            });
        ui.add_space(14.);
        theme::control_row(ui);
        if self.remote.is_connected() || self.remote.is_connecting() {
            let width = remote_starter_action_width(ui, lang, self.remote.is_connected());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width().min(width), 32.),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    self.remote.header_command(ui, &ctx);
                },
            );
            if self.remote.has_recordings() {
                ui.add_space(12.);
                let enabled = self.remote.interactive_ready();
                let w = width.min(ui.available_width());
                ui.allocate_ui_with_layout(Vec2::new(w, 32.),
                    egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add_enabled_ui(enabled, |ui| self.remote.recording_picker(ui, &ctx, w));
                    });
            }
        } else if self.remote.header_command(ui, &ctx) {
            self.show_settings = true;
            settings::select_topic(&ctx, settings::Topic::Remote);
        }
    }

    pub(super) fn welcome(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let space = ui.available_rect_before_wrap();
        let busy = self.open_rx.is_some();
        let remote = self.remote.open;
        let capture = !remote && self.capture.capabilities().available;
        let narrow = space.width() < 340.0;
        let margin = if narrow {
            egui::Margin::symmetric(8, 12)
        } else {
            egui::Margin::symmetric(24, 22)
        };
        let card_width = if narrow {
            space.width().min(400.0)
        } else {
            (space.width() - 16.0).clamp(240.0, 400.0)
        };
        let inner_width =
            (card_width - f32::from(margin.left) - f32::from(margin.right)).max(1.0);
        let center = space.center();
        let content_height = if busy {
            156.
        } else if capture {
            316.
        } else if remote {
            232.
        } else {
            202.
        };
        let card_height = content_height + f32::from(margin.top) + f32::from(margin.bottom);
        let top = (center.y - card_height * 0.54).max(space.top() + 4.);
        let bounds = Rect::from_min_size(
            egui::pos2(center.x - card_width / 2., top),
            Vec2::new(card_width, (space.bottom() - top).max(1.0)),
        );
        let mut stage = ui.new_child(
            egui::UiBuilder::new()
                .id_salt("capture-ready")
                .max_rect(bounds),
        );
        theme::surfaces::card_frame()
            .inner_margin(margin)
            .show(&mut stage, |ui| {
                ui.set_width(inner_width);
                ui.vertical_centered(|ui| {
                    if space.height() >= card_height {
                        let (art, _) =
                            ui.allocate_exact_size(Vec2::new(108., 69.), egui::Sense::hover());
                        identity(ui.painter(), art);
                        ui.add_space(10.);
                    }
                    if remote {
                        self.remote_starter(ui);
                        return;
                    }
                    if busy {
                        self.opening.show(ui, false);
                        return;
                    }
                    let lang = crate::i18n::current(&ctx);
                    ui.label(
                        RichText::new("Pakt")
                            .color(theme::INK)
                            .size(22.)
                            .strong(),
                    );
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(crate::i18n::t(
                            lang,
                            "Live packet capture, topology & deep protocol analysis",
                            "实时抓包、拓扑关系与协议深度解析",
                        ))
                        .size(12.5)
                        .color(theme::MUTED),
                    );
                    ui.add_space(16.);
                    theme::control_row(ui);
                    if capture {
                        let w = inner_width.min(284.);
                        ui.allocate_ui_with_layout(
                            Vec2::new(w, 32.),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                let button = theme::control_width(
                                    ui,
                                    crate::i18n::t(lang, "Start Capture", "开始采集"),
                                );
                                self.interface_picker(
                                    ui,
                                    "welcome-interface",
                                    (w - button - ui.spacing().item_spacing.x - 5.).max(80.),
                                );
                                self.capture_action(ui, &ctx);
                            },
                        );
                        ui.add_space(4.);
                        let filter = self.capture.filter.trim();
                        let options = if filter.is_empty() {
                            crate::i18n::t(lang, "Capture Options", "采集选项").to_owned()
                        } else if lang.is_en() {
                            format!("Capture filter   {filter}")
                        } else {
                            format!("已限定流量   {filter}")
                        };
                        let link = ui
                            .add(
                                egui::Label::new(
                                    RichText::new(&options).size(12.5).color(theme::MUTED),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if link
                            .clone()
                            .on_hover_text(if filter.is_empty() {
                                crate::i18n::t(
                                    lang,
                                    "Open capture & storage settings",
                                    "打开采集与存储设置",
                                )
                            } else {
                                &options
                            })
                            .clicked()
                        {
                            settings::select_topic(&ctx, settings::Topic::Recording);
                            self.show_settings = true;
                        }
                        ui.add_space(14.);
                    }
                    let open_clicked = ui
                        .scope(|ui| {
                            let widgets = &mut ui.visuals_mut().widgets;
                            widgets.inactive.weak_bg_fill = theme::PAPER;
                            widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
                            ui.add(
                                theme::control_button(
                                    RichText::new(crate::i18n::t(
                                        lang,
                                        "Open Capture File…",
                                        "打开抓包文件…",
                                    ))
                                    .size(14.5)
                                    .color(theme::ACCENT_STRONG),
                                )
                                .corner_radius(8.0)
                                .min_size(Vec2::new(
                                    inner_width.min(284.),
                                    theme::CONTROL_HEIGHT + theme::CONTROL_GAP,
                                )),
                            )
                            .clicked()
                        })
                        .inner;
                    if open_clicked {
                        self.request_action(Action::Open, &ctx);
                    }
                    ui.add_space(6.);
                    ui.label(
                        RichText::new(crate::i18n::t(
                            lang,
                            "Or drop a PCAP / PCAPNG file here",
                            "也可拖入 PCAP 或 PCAPNG",
                        ))
                        .size(12.0)
                        .color(theme::MUTED),
                    );
                });
            });
    }
}

fn identity(p: &egui::Painter, r: Rect) {
    let c = r.center();
    let hub = c - Vec2::new(21., 0.);
    for (dy, color) in [
        (-25., theme::ACCENT),
        (0., theme::ACTIVE),
        (25., egui::Color32::from_rgb(113, 91, 165)),
    ] {
        let target = c + Vec2::new(29., dy);
        let path = egui::epaint::CubicBezierShape::from_points_stroke(
            [
                hub,
                hub + Vec2::new(26., 0.),
                target - Vec2::new(24., 0.),
                target,
            ],
            false,
            egui::Color32::TRANSPARENT,
            Stroke::new(1.8_f32, color.gamma_multiply(0.65)),
        );
        p.add(path);
        p.circle_filled(target, 6., color.gamma_multiply(0.13));
        p.circle_stroke(target, 5., Stroke::new(1.65_f32, color));
    }
    p.circle_filled(hub, 16., theme::SELECTION);
    p.circle_stroke(hub, 12., Stroke::new(1.8_f32, theme::ACCENT));
    p.circle_filled(hub, 5.5, theme::ACCENT);
}

fn remote_starter_action_width(
    ui: &egui::Ui,
    lang: crate::i18n::Language,
    connected: bool,
) -> f32 {
    let combo_w = if lang.is_en() { 96.0 } else { 78.0 };
    let content_w = if connected {
        combo_w
            + theme::control_width(
                ui,
                crate::i18n::t(lang, "Start Listening", "开始监听"),
            )
            .max(theme::control_width(
                ui,
                crate::i18n::t(lang, "Preparing…", "正在准备…"),
            ))
    } else {
        let status_w = [
            crate::i18n::t(lang, "Connecting…", "正在连接…"),
            crate::i18n::t(lang, "Starting service…", "正在启动服务…"),
            crate::i18n::t(lang, "Restarting service…", "正在重启服务…"),
        ]
        .into_iter()
        .map(|label| theme::control_width(ui, label))
        .fold(0.0_f32, f32::max);
        theme::control_width(ui, crate::i18n::t(lang, "Cancel", "取消")) + status_w
    };
    content_w + ui.spacing().item_spacing.x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_starter_action_width_accommodates_english_combo_and_service_status() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        ctx.set_style(style);

        for zoom in [1.0_f32, 1.2, 1.3] {
            ctx.set_zoom_factor(zoom);
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    theme::control_row(ui);
                    let en = crate::i18n::Language::En;
                    let connected_w = remote_starter_action_width(ui, en, true);
                    let needed_connected = 96.0
                        + ui.spacing().item_spacing.x
                        + theme::control_width(ui, "Start Listening");
                    assert!(
                        connected_w >= needed_connected,
                        "connected width {connected_w} < needed {needed_connected} at zoom {zoom}"
                    );
                    assert!(
                        connected_w <= 352.0,
                        "connected width {connected_w} overflowed card inner width 352"
                    );

                    let connecting_w = remote_starter_action_width(ui, en, false);
                    let needed_connecting = theme::control_width(ui, "Cancel")
                        + ui.spacing().item_spacing.x
                        + theme::metrics::Size::Regular.text_width(ui, "Restarting service…");
                    assert!(
                        connecting_w >= needed_connecting,
                        "connecting width {connecting_w} < needed {needed_connecting} at zoom {zoom}"
                    );
                    assert!(
                        connecting_w <= 352.0,
                        "connecting width {connecting_w} overflowed card inner width 352"
                    );
                });
            });
        }
        theme::sync_thread_language(&egui::Context::default());
    }
}
