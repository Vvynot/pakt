//! Native, opt-in component workbench. It never constructs an Analyzer,
//! opens a recording, reads a host profile, or starts a capture worker.
use super::{workbench_bar as bar, write_probe_ppm};
use crate::theme::{self, controls, metrics::Size, surfaces, Disclosure};
use eframe::egui::{self, Context, Id, Response, Ui};
use std::{path::PathBuf, time::Instant};

const SCALING: [(u16, &str); 5] = [
    (90, "90%"),
    (100, "100%"),
    (110, "110%"),
    (120, "120%"),
    (130, "130%"),
];
const FILTERS: [&str; 5] = [
    "协议 · UDP",
    "对端 · 192.0.2.10",
    "端口 · 443",
    "应用 · Video Studio",
    "长度 ≥ 200 B",
];

struct Preview {
    scale: u16,
    guides: bool,
    disabled: bool,
    long_text: bool,
    remote: bool,
    fields: [String; 4],
    tab: usize,
    protocol: &'static str,
    tags: Vec<&'static str>,
    dialog: bool,
    capture: Option<PathBuf>,
    started: Instant,
    sent: bool,
}

pub(super) fn run(options: eframe::NativeOptions) -> eframe::Result {
    eframe::run_native(
        "Protocol Analyzer · 控件预览",
        options,
        Box::new(|cc| {
            theme::install(cc);
            let app = Preview::new();
            cc.egui_ctx.set_zoom_factor(f32::from(app.scale) / 100.);
            Ok(Box::new(app))
        }),
    )
}

impl Preview {
    fn new() -> Self {
        Self {
            scale: 110,
            guides: std::env::var("PA_DEBUG_LAYOUT").as_deref() == Ok("1"),
            disabled: false,
            long_text: false,
            remote: false,
            fields: Default::default(),
            tab: 0,
            protocol: "全部协议",
            tags: FILTERS[..3].to_vec(),
            dialog: false,
            capture: std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").map(PathBuf::from),
            started: Instant::now(),
            sent: false,
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        theme::control_row(ui);
        ui.horizontal_wrapped(|ui| {
            ui.strong("控件预览");
            ui.separator();
            let old = self.scale;
            controls::choices(ui, &mut self.scale, &SCALING);
            if self.scale != old {
                ui.ctx().set_zoom_factor(f32::from(self.scale) / 100.);
            }
            ui.checkbox(&mut self.guides, "点击范围");
            bar::set_guides(ui.ctx(), self.guides);
            ui.checkbox(&mut self.long_text, "长文本");
            ui.checkbox(&mut self.disabled, "禁用");
        });
    }

    fn controls(&mut self, ui: &mut Ui) {
        for (index, size) in [Size::Regular, Size::Compact].into_iter().enumerate() {
            ui.push_id(index, |ui| {
                size.apply(ui.spacing_mut());
                // This specimen compares *inside* spacing. Keep column origins
                // aligned while preserving the two controls' actual bounds.
                ui.spacing_mut().item_spacing.x = theme::CONTROL_GAP;
                ui.horizontal_wrapped(|ui| {
                    let name = if size == Size::Regular {
                        "常规"
                    } else {
                        "紧凑"
                    };
                    ui.add_sized(
                        [96., size.height()],
                        egui::Label::new(format!("{name} · {} pt", size.height())),
                    );
                    let text = if self.long_text {
                        "清除此行输入内容"
                    } else {
                        "清空输入"
                    };
                    let action = ui.add(size.button(text).min_size(egui::vec2(
                        Size::Regular.button_width(ui, text),
                        size.height(),
                    )));
                    let menu = Disclosure::new("更多", size).menu(ui, |ui| {
                        controls::menu_layout(ui, 2);
                        if ui.add(controls::menu_item("示例弹窗")).clicked() {
                            self.dialog = true;
                            ui.close_menu();
                        }
                        if ui.add(controls::menu_item("还原条件")).clicked() {
                            self.tags = FILTERS.to_vec();
                            ui.close_menu();
                        }
                    });
                    let menu_width = Disclosure::new("更多", Size::Regular).width(ui);
                    ui.add_space((menu_width - menu.rect.width()).max(0.));
                    let choice = controls::combo("protocol")
                        .width(114.)
                        .truncate()
                        .selected_text(self.protocol)
                        .show_ui(ui, |ui| {
                            controls::compact_row(ui);
                            for value in ["全部协议", "TCP", "UDP", "ARP", "ICMPv6"] {
                                ui.selectable_value(&mut self.protocol, value, value);
                            }
                        })
                        .response;
                    let field = ui.add(
                        size.field(&mut self.fields[index])
                            .hint_text("查找主机或地址")
                            .desired_width(theme::metrics::field_width(158.)),
                    );
                    if action.clicked() {
                        self.fields[index].clear();
                    }
                    if self.guides {
                        let field = ui.ctx().read_response(field.id).unwrap_or(field);
                        for response in [action, menu, choice, field] {
                            guide(ui, &response, size);
                        }
                    }
                });
            });
        }
    }
    fn page(&mut self, ui: &mut Ui) {
        theme::control_row(ui);
        ui.horizontal_wrapped(|ui| {
            controls::choices(ui, &mut self.remote, &[(false, "本机"), (true, "远端")]);
            ui.separator();
            if theme::prominent_action(ui, "预览弹窗", true, theme::ACCENT).clicked() {
                self.dialog = true;
            }
            if theme::header_action(ui, "重置条件", false).clicked() {
                self.tags = FILTERS.to_vec();
            }
            ui.add_enabled(false, theme::control_button("导出选区…"));
        });
        ui.add_space(8.);
        self.controls(ui);
        ui.add_space(12.);
        ui.horizontal_wrapped(|ui| {
            for (i, name) in ["拓扑", "报文", "连接与诊断"].into_iter().enumerate() {
                if bar::tab(ui, name, self.tab == i).clicked() {
                    self.tab = i;
                }
            }
        });
        ui.separator();
        let width = bar::action_width(ui, "清除条件");
        let mut row = bar::CompactBar::new(ui, "tags", width);
        let mut remove = None;
        let items = if self.long_text {
            FILTERS.as_slice()
        } else {
            self.tags.as_slice()
        };
        bar::tag_strip(
            &mut row.leading,
            items,
            |t| *t,
            |ui, text| {
                let clicked = theme::filter_chip(ui, text, text).clicked();
                if clicked {
                    remove = Some(*text);
                }
                clicked
            },
        );
        let has_items = !items.is_empty();
        if let Some(text) = remove {
            self.tags = items.iter().copied().filter(|&t| t != text).collect();
            self.long_text = false;
        }
        if bar::action(&mut row.trailing, "清除条件", has_items).clicked() {
            self.tags.clear();
            self.long_text = false;
        }
        let width = bar::action_width(ui, "全部报文");
        let mut row = bar::CompactBar::new(ui, "query", width);
        bar::search_edit(
            &mut row.leading,
            Id::new("preview-search"),
            &mut self.fields[2],
            "查找协议、IP、端口或关键词",
            theme::CAPTION_TEXT_SIZE,
        );
        if bar::action(&mut row.trailing, "全部报文", true).clicked() {
            self.tab = 1;
        }
        ui.add_space(12.);
        ui.horizontal_wrapped(|ui| {
            theme::controls::compact_row(ui);
            for (i, label) in ["双向连接", "协议事务", "异常诊断"].into_iter().enumerate() {
                if theme::segmented_tab(ui, label, self.tab == i).clicked() {
                    self.tab = i;
                }
            }
            ui.separator();
            for proto in ["全部协议", "TCP", "UDP"] {
                let dot = match proto {
                    "TCP" => Some(theme::TCP),
                    "UDP" => Some(theme::UDP),
                    _ => None,
                };
                if theme::toggle_pill(ui, proto, self.protocol == proto, dot, None).clicked() {
                    self.protocol = proto;
                }
            }
        });
        ui.add_space(8.);
        theme::section(ui, "连接选项")
            .default_open(true)
            .show(ui, |ui| {
                theme::setting_row(ui, "SSH 主机", |ui| {
                    ui.add(
                        Size::Regular
                            .field(&mut self.fields[3])
                            .hint_text("lab.example")
                            .desired_width(230.),
                    );
                });
                theme::setting_row(ui, "当前来源", |ui| {
                    ui.horizontal(|ui| {
                        ui.label(if self.remote {
                            "远端实验室"
                        } else {
                            "本机"
                        });
                    });
                });
            });
    }
}

fn guide(ui: &Ui, response: &Response, size: Size) {
    let r = response.interact_rect;
    let deviation = (r.height() - size.height()).abs() * ui.ctx().pixels_per_point();
    let color = if deviation > 1.05 {
        theme::ERROR
    } else {
        theme::ACCENT
    };
    let paint = ui.painter();
    paint.rect_stroke(
        r,
        0,
        egui::Stroke::new(1.0_f32, color),
        egui::StrokeKind::Inside,
    );
    paint.line_segment(
        [r.left_center(), r.right_center()],
        egui::Stroke::new(0.5_f32, theme::with_alpha(color, 90)),
    );
    response
        .clone()
        .on_hover_text(format!("{:.1} × {:.1} pt", r.width(), r.height()));
}

impl eframe::App for Preview {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("preview-toolbar")
            .frame(controls::frame(theme::TOOLBAR))
            .show(ctx, |ui| self.header(ui));
        egui::TopBottomPanel::bottom("preview-footer")
            .frame(controls::frame(theme::TOOLBAR))
            .show(ctx, |ui| {
                controls::compact_row(ui);
                ui.horizontal_wrapped(|ui| {
                    controls::text_menu(ui, "布局参数", |ui| {
                        ui.label(format!(
                            "外侧间距 {} pt   ·   紧凑间距 {} pt",
                            theme::CONTROL_GAP,
                            theme::DENSE_GAP
                        ));
                        ui.label(format!("输入框内边距 {} pt", theme::metrics::FIELD_INSET));
                    });
                    let px = ctx.pixels_per_point();
                    theme::caption(
                        ui,
                        &format!(
                            "{:.0} × {:.0} pt   ·   {px:.2} px/pt",
                            ctx.screen_rect().width(),
                            ctx.screen_rect().height()
                        ),
                    );
                    if self.guides {
                        theme::caption(ui, "蓝线为点击范围，红线表示高度偏差超过 1 像素");
                    }
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add_space(12.);
                ui.add_enabled_ui(!self.disabled, |ui| self.page(ui));
            });
        });
        if self.dialog {
            let result = surfaces::modal(ctx, "preview-modal").show(ctx, |ui| {
                surfaces::dialog_header(ui, 370., "清除当前筛选条件？");
                surfaces::actions(ui, |ui| {
                    if ui.add(theme::control_button("取消")).clicked() {
                        self.dialog = false;
                    }
                    if theme::prominent_action(ui, "清除条件", true, theme::ACCENT).clicked() {
                        self.tags.clear();
                        self.long_text = false;
                        self.dialog = false;
                    }
                });
            });
            if result.should_close() {
                self.dialog = false;
            }
        }
        if let Some(path) = self.capture.as_deref() {
            let image = ctx.input(|i| {
                i.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });
            if let Some(image) = image {
                let result = write_probe_ppm(path, &image);
                eprintln!(
                    "probe screenshot={result:?} pixels={}x{} pixels_per_point={:.3}",
                    image.size[0],
                    image.size[1],
                    ctx.pixels_per_point()
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if !self.sent && self.started.elapsed().as_millis() >= 500 {
                eprintln!(
                    "SCREENSHOT_READY mode=controls elapsed_ms={}",
                    self.started.elapsed().as_millis()
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                self.sent = true;
            }
            theme::request_paced_repaint(ctx, 16);
        }
    }
}
