//! Menus and expandable sections share one trailing icon, one hit target
//! and the same measurement in their open and closed states.
use super::{
    focus, line, metrics::Size, metrics::RADIUS, ACCENT_STRONG, MUTED, ROLL_OVER, SELECTION,
};
use eframe::egui::{self, vec2, Align, Color32, FontId, Rect, Response, Stroke, Ui};

fn draw_chevron(ui: &Ui, rect: Rect, color: Color32, angle: f32) {
    let mid = rect.center();
    let rotation = egui::emath::Rot2::from_angle(angle);
    ui.painter_at(rect).add(egui::Shape::line(
        vec![
            mid + rotation * vec2(-3.75, -1.8),
            mid + rotation * vec2(0., 1.8),
            mid + rotation * vec2(3.75, -1.8),
        ],
        Stroke::new(1.4_f32, color),
    ));
}

pub(crate) fn chevron(ui: &Ui, rect: Rect, color: Color32, expanded: bool) {
    draw_chevron(
        ui,
        rect,
        color,
        if expanded { std::f32::consts::PI } else { 0. },
    );
}

/// A section reveals content below it. Keep egui's persistent state, keyboard
/// handling and animation. Only the icon and the row typography are ours.
pub(crate) fn section(ui: &Ui, title: impl Into<String>) -> egui::CollapsingHeader {
    let font_size = Size::for_row(ui).font_size();
    egui::CollapsingHeader::new(egui::RichText::new(title).size(font_size)).icon(
        |ui, openness, icon| {
            let angle = (openness - 1.) * std::f32::consts::FRAC_PI_2;
            draw_chevron(ui, icon.rect, ui.style().interact(icon).text_color(), angle);
        },
    )
}

pub(crate) struct Disclosure<'a> {
    label: &'a str,
    size: Size,
    quiet: bool,
}

impl<'a> Disclosure<'a> {
    pub(crate) fn new(label: &'a str, size: Size) -> Self {
        Self {
            label,
            size,
            quiet: false,
        }
    }

    pub(crate) fn quiet(mut self) -> Self {
        self.quiet = true;
        self
    }

    pub(crate) fn width(&self, ui: &Ui) -> f32 {
        self.size.button_width(ui, self.label) + ui.spacing().icon_width + ui.spacing().icon_spacing
    }

    fn button(&self, ui: &Ui) -> egui::Button<'static> {
        let width = self
            .width(ui)
            .min(ui.available_width().max(self.size.height()));
        self.size
            .button("")
            .min_size(vec2(width, self.size.height()))
            .frame(!self.quiet)
    }

    pub(crate) fn show(self, ui: &mut Ui, expanded: bool) -> Response {
        let response = ui.add(self.button(ui));
        self.finish(ui, response, expanded)
    }

    pub(crate) fn menu(self, ui: &mut Ui, items: impl FnOnce(&mut Ui)) -> Response {
        let menu = egui::menu::menu_custom_button(ui, self.button(ui), items);
        self.finish(ui, menu.response, menu.inner.is_some())
    }

    fn finish(self, ui: &Ui, response: Response, expanded: bool) -> Response {
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::Button,
                ui.is_enabled(),
                expanded,
                self.label,
            )
        });
        let rect = response.rect;
        if self.quiet && (expanded || response.hovered()) {
            ui.painter()
                .rect_filled(rect, RADIUS, if expanded { SELECTION } else { ROLL_OVER });
        }
        let inner = rect.shrink2(vec2(self.size.padding().x, 0.));
        let right = (inner.right() - ui.spacing().icon_width).max(inner.left());
        let (mut label, icon) = inner.split_left_right_at_x(right);
        label.max.x -= ui.spacing().icon_spacing;
        let color = if self.quiet {
            if expanded || response.hovered() {
                ACCENT_STRONG
            } else {
                MUTED
            }
        } else {
            ui.style().interact(&response).text_color()
        };
        line(
            ui.painter(),
            label,
            self.label,
            FontId::proportional(self.size.font_size()),
            color,
            Align::Center,
        );
        chevron(ui, icon, color, expanded);
        if response.has_focus() {
            focus(ui.painter(), rect);
        }
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    }
}
