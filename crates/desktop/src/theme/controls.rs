//! Physical controls shared by the source, timeline and workbench toolbars.
//! Size belongs to the row. Never mix regular and compact actions in one row.
use super::{focus, line, CANVAS, INK, MUTED, PANEL, ROLL_OVER};
use eframe::egui::{self, vec2, Align, Color32, FontId, Rect, Response, Sense, Stroke, Ui};

pub(crate) use super::metrics::{
    Size, CAPTION_TEXT_SIZE, COMPACT_HEIGHT, CONTROL_GAP, CONTROL_HEIGHT, CONTROL_TEXT_SIZE,
    DENSE_GAP, INSET, RADIUS,
};

pub(crate) fn control_row(ui: &mut Ui) {
    super::sync_thread_language(ui.ctx());
    Size::Regular.apply(ui.spacing_mut());
    let styles = &mut ui.style_mut().text_styles;
    styles.insert(egui::TextStyle::Body, FontId::proportional(CONTROL_TEXT_SIZE));
    styles.insert(egui::TextStyle::Button, FontId::proportional(CONTROL_TEXT_SIZE));
}

pub(crate) fn compact_row(ui: &mut Ui) {
    super::sync_thread_language(ui.ctx());
    Size::Compact.apply(ui.spacing_mut());
    let styles = &mut ui.style_mut().text_styles;
    styles.insert(egui::TextStyle::Body, FontId::proportional(CAPTION_TEXT_SIZE));
    styles.insert(egui::TextStyle::Button, FontId::proportional(CAPTION_TEXT_SIZE));
}

pub(crate) fn frame(fill: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .inner_margin(egui::Margin::symmetric(INSET, 4))
}

pub(crate) fn control_button(label: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    Size::Regular.button(label)
}

pub(crate) fn compact_button(label: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    Size::Compact.button(label)
}

/// Top-level text menus use the same trigger as adjacent actions. Keep
/// submenus on Ui::menu_button so egui handles hover traversal and closing.
pub(crate) fn text_menu<R>(
    ui: &mut Ui,
    label: impl Into<egui::WidgetText>,
    items: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<Option<R>> {
    let button = Size::for_row(ui).button(label);
    egui::menu::menu_custom_button(ui, button, items)
}

/// Menus size their own columns. Keep the full-height hit area and prevent
/// narrow cached popup widths from wrapping menu labels into vertical slivers.
pub(crate) fn menu_item(label: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    egui::Button::new(label)
        .wrap_mode(egui::TextWrapMode::Extend)
        .corner_radius(RADIUS)
}

/// Native popup content inherits its parent's style. Do not let a 28 pt
/// toolbar force all rows to 28 pt. In a short viewport reserve space for
/// menu margins and separators before sharing the remainder between items.
pub(crate) fn menu_layout(ui: &mut Ui, max_items: usize) {
    compact_row(ui);
    let room = (ui.ctx().screen_rect().height() - 48.).max(0.);
    let slot = (room / max_items.max(1) as f32).floor();
    let spacing = ui.spacing_mut();
    spacing.item_spacing.y = 0.;
    spacing.interact_size.y = slot.clamp(20., COMPACT_HEIGHT);
    spacing.button_padding.y = 0.;
}

pub(crate) fn combo(id: impl std::hash::Hash) -> egui::ComboBox {
    egui::ComboBox::from_id_salt(id)
        .icon(|ui, rect, visuals, open, _| chevron(ui, rect, visuals.text_color(), open))
}

pub(crate) use super::disclosure::chevron;

/// Paint the recessed macOS segmented control track shared by `Segments` and
/// `workbench_bar::segmented_tabs`.
pub(crate) fn paint_segment_track(painter: &egui::Painter, rect: Rect, radius: f32) {
    painter.rect_filled(rect, radius, PANEL);
    painter.rect_stroke(
        rect,
        radius,
        Stroke::new(1.0_f32, Color32::from_black_alpha(12)),
        egui::StrokeKind::Inside,
    );
}

/// Paint the elevated pure-white active thumb of a macOS segmented control.
pub(crate) fn paint_segment_thumb(painter: &egui::Painter, rect: Rect, radius: f32) {
    // Use `spread: 1` so the shadow rect is strictly larger than the thumb rect
    // (preventing `Shape::Rect` hit/bounds queries from matching the offset shadow
    // instead of the crisp thumb itself).
    let shadow = egui::epaint::Shadow {
        offset: [0, 1],
        blur: 4,
        spread: 1,
        color: Color32::from_black_alpha(12),
    };
    painter.add(shadow.as_shape(rect, radius));
    painter.rect_filled(rect, radius, CANVAS);
    painter.rect_stroke(
        rect,
        radius,
        Stroke::new(1.0_f32, Color32::from_black_alpha(22)),
        egui::StrokeKind::Inside,
    );
}

/// Subtle hover wash inside a recessed `PANEL` segmented track.
pub(crate) fn paint_segment_hover(painter: &egui::Painter, rect: Rect, radius: f32) {
    painter.rect_filled(rect, radius, Color32::from_white_alpha(130));
}

/// Segments use the whole row height for input so hit targets have zero dead
/// edges. Each row gets a unique parent id even when another group repeats
/// labels.
pub(crate) struct Segments {
    rect: Rect,
    id: egui::Id,
    cells: usize,
    size: Size,
}
impl Segments {
    pub(crate) fn new(ui: &mut Ui, width: f32, cells: usize) -> Self {
        Self::sized(ui, width, cells, Size::Regular)
    }

    #[allow(dead_code)]
    pub(crate) fn compact(ui: &mut Ui, width: f32, cells: usize) -> Self {
        Self::sized(ui, width, cells, Size::Compact)
    }

    fn sized(ui: &mut Ui, width: f32, cells: usize, size: Size) -> Self {
        debug_assert!(cells > 0);
        let (rect, response) = ui.allocate_exact_size(vec2(width, size.height()), Sense::hover());
        let track_radius = match size {
            Size::Regular => 8.0,
            Size::Compact => 7.0,
        };
        paint_segment_track(ui.painter(), rect, track_radius);
        Self {
            rect,
            id: response.id,
            cells,
            size,
        }
    }

    pub(crate) fn item(&self, ui: &mut Ui, index: usize, label: &str, selected: bool) -> Response {
        debug_assert!(index < self.cells);
        let edge = |i: usize| self.rect.left() + self.rect.width() * (i as f32 / self.cells as f32);
        let mut slot = self.rect;
        slot.min.x = edge(index);
        slot.max.x = edge(index + 1);
        segment(ui, slot, self.id.with(index), label, selected, self.size)
    }
}

pub(crate) fn choices<T: Copy + PartialEq>(ui: &mut Ui, selected: &mut T, choices: &[(T, &str)]) {
    choices_sized(ui, selected, choices, Size::Regular);
}

pub(crate) fn compact_choices<T: Copy + PartialEq>(
    ui: &mut Ui,
    selected: &mut T,
    choices: &[(T, &str)],
) {
    choices_sized(ui, selected, choices, Size::Compact);
}

fn choices_sized<T: Copy + PartialEq>(
    ui: &mut Ui,
    selected: &mut T,
    choices: &[(T, &str)],
    size: Size,
) {
    let width = choices
        .iter()
        .map(|(_, label)| size.button_width(ui, label))
        .fold(size.height(), f32::max);
    let available = ui.available_width().max(1.);
    if width * choices.len() as f32 > available {
        // Do not wrap an exclusive group into an ambiguous second row.
        let fallback = crate::i18n::tr(ui.ctx(), "Select", "选择");
        let active = choices
            .iter()
            .find(|(v, _)| v == selected)
            .map_or(fallback, |(_, s)| *s);
        let response = combo(ui.next_auto_id())
            .width(available.min(width + ui.spacing().icon_width + ui.spacing().icon_spacing))
            .truncate()
            .selected_text(egui::RichText::new(active).size(size.font_size()))
            .show_ui(ui, |ui| {
                compact_row(ui);
                for &(value, label) in choices {
                    ui.selectable_value(
                        selected,
                        value,
                        egui::RichText::new(label).size(size.font_size()),
                    );
                }
            })
            .response;
        response.on_hover_text(active);
        return;
    }
    if !choices.is_empty() {
        let segments = Segments::sized(ui, width * choices.len() as f32, choices.len(), size);
        for (index, &(value, label)) in choices.iter().enumerate() {
            if segments
                .item(ui, index, label, *selected == value)
                .clicked()
            {
                *selected = value;
            }
        }
    }
}

/// Keep full-row hit targets with zero dead edges. Regular segments paint their
/// active white pill at the exact `CONTROL_HEIGHT` edge for toolbar alignment,
/// while compact segments tuck cleanly inside the recessed `PANEL` track.
fn segment(
    ui: &mut Ui,
    rect: Rect,
    id: egui::Id,
    label: &str,
    selected: bool,
    size: Size,
) -> Response {
    let response = ui.interact(rect, id, Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            label,
        )
    });
    let (pill_rect, pill_radius) = match size {
        Size::Regular => (rect, f32::from(RADIUS)),
        Size::Compact => (rect.shrink(1.5), 5.5),
    };
    let painter = ui.painter();
    if selected {
        paint_segment_thumb(painter, pill_rect, pill_radius);
    } else if response.hovered() {
        paint_segment_hover(painter, pill_rect, pill_radius);
    }
    if response.has_focus() {
        focus(painter, pill_rect);
    }
    let text_color = if selected || response.hovered() {
        INK
    } else {
        MUTED
    };
    line(
        painter,
        pill_rect,
        label,
        FontId::proportional(size.font_size()),
        text_color,
        Align::Center,
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Even an unframed stepper has a full-height hit area and focus ring.
pub(crate) fn step_button(ui: &mut Ui, label: &str, hint: &str) -> Response {
    step_button_sized(ui, label, hint, Size::Regular, COMPACT_HEIGHT)
}

pub(crate) fn compact_step_button(ui: &mut Ui, label: &str, hint: &str) -> Response {
    step_button_sized(ui, label, hint, Size::Compact, 20.0)
}

fn step_button_sized(ui: &mut Ui, label: &str, hint: &str, size: Size, width: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(width, size.height()), Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    if response.hovered() || response.is_pointer_button_down_on() {
        let fill = if response.is_pointer_button_down_on() {
            super::SELECTION
        } else {
            ROLL_OVER
        };
        ui.painter().rect_filled(rect.shrink(1.0), RADIUS - 1, fill);
    }
    if response.has_focus() {
        focus(ui.painter(), rect);
    }
    // Use uniform-stroke monospace glyphs so `−` and `+` never lose their
    // horizontal strokes under high-contrast serif proportional fonts.
    line(
        ui.painter(),
        rect,
        label,
        FontId::monospace(size.font_size()),
        if response.hovered() {
            super::ACCENT_STRONG
        } else {
            INK
        },
        Align::Center,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hint)
}

pub(crate) fn dismiss(ui: &mut Ui, hint: &str) -> Response {
    let close = egui::RichText::new("×")
        .size(CAPTION_TEXT_SIZE)
        .color(MUTED);
    ui.add_sized(
        egui::Vec2::splat(COMPACT_HEIGHT),
        compact_button(close).frame(false),
    )
    .on_hover_text(hint)
}
