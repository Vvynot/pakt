//! The two supported densities. Layout, painting and hit tests share a size.
//! Sizes use logical points. Only strokes and separators snap to device pixels.
use eframe::egui::{self, vec2, Align, FontId, Ui, Vec2};

pub(crate) const CONTROL_HEIGHT: f32 = 28.;
pub(crate) const COMPACT_HEIGHT: f32 = 24.;
pub(crate) const CONTROL_GAP: f32 = 8.;
pub(crate) const DENSE_GAP: f32 = 4.;
pub(crate) const CONTROL_TEXT_SIZE: f32 = 14.;
pub(crate) const CAPTION_TEXT_SIZE: f32 = 13.;
pub(crate) const INSET: i8 = 12;
pub(crate) const RADIUS: u8 = 7;
pub(crate) const ICON: f32 = 16.;
pub(crate) const FIELD_INSET: i8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Size {
    Regular,
    Compact,
}

impl Size {
    pub(crate) fn for_row(ui: &Ui) -> Self {
        if ui.spacing().interact_size.y <= COMPACT_HEIGHT {
            Self::Compact
        } else {
            Self::Regular
        }
    }

    pub(crate) const fn height(self) -> f32 {
        match self {
            Self::Regular => CONTROL_HEIGHT,
            Self::Compact => COMPACT_HEIGHT,
        }
    }

    pub(crate) const fn font_size(self) -> f32 {
        match self {
            Self::Regular => CONTROL_TEXT_SIZE,
            Self::Compact => CAPTION_TEXT_SIZE,
        }
    }

    pub(crate) const fn padding(self) -> Vec2 {
        match self {
            Self::Regular => vec2(8., 3.),
            Self::Compact => vec2(6., 2.),
        }
    }

    pub(crate) fn apply(self, spacing: &mut egui::style::Spacing) {
        spacing.interact_size.y = self.height();
        spacing.button_padding = self.padding();
        spacing.item_spacing.x = match self {
            Self::Regular => CONTROL_GAP,
            Self::Compact => DENSE_GAP,
        };
    }

    pub(crate) fn text_width(self, ui: &Ui, text: &str) -> f32 {
        let font = FontId::proportional(self.font_size());
        ui.fonts(|f| {
            f.layout_no_wrap(text.to_owned(), font, super::INK)
                .size()
                .x
                .ceil()
        })
    }

    pub(crate) fn button_width(self, ui: &Ui, text: &str) -> f32 {
        self.text_width(ui, text) + self.padding().x * 2.
    }

    /// Different fallback fonts can share a line box yet put their visible
    /// strokes on different rows. Match the optical center of a neighbouring
    /// label. Use a constant sample for counters so digits never move the row.
    pub(crate) fn caption_shift(self, ui: &Ui, sample: &str, reference: &str) -> f32 {
        if sample.is_empty() || sample == reference {
            return 0.;
        }
        let delta = ui.fonts(|fonts| {
            let center = |s: &str| {
                let run = fonts.layout_no_wrap(
                    s.to_owned(),
                    FontId::proportional(self.font_size()),
                    super::MUTED,
                );
                if run.mesh_bounds.is_finite() && run.mesh_bounds.is_positive() {
                    run.mesh_bounds.center().y - run.rect.center().y
                } else {
                    0.
                }
            };
            center(reference) - center(sample)
        });
        let scale = ui.ctx().pixels_per_point();
        (delta.clamp(-2., 2.) * scale).round() / scale
    }

    pub(crate) fn button(self, label: impl Into<egui::WidgetText>) -> egui::Button<'static> {
        let button = egui::Button::new(label);
        // Small bypasses the enclosing row's min-height in egui 0.31.
        let button = match self {
            Self::Regular => button,
            Self::Compact => button.small(),
        };
        button
            .min_size(vec2(0., self.height()))
            .corner_radius(RADIUS)
            .wrap_mode(egui::TextWrapMode::Extend)
    }

    /// TextEdit uses its outer rect for interaction and returns its padded
    /// inner rect to callers. Center both the hint and typed text within it.
    pub(crate) fn field(self, text: &mut String) -> egui::TextEdit<'_> {
        egui::TextEdit::singleline(text)
            .font(FontId::proportional(self.font_size()))
            .min_size(vec2(0., self.height()))
            .vertical_align(Align::Center)
            .margin(egui::Margin::symmetric(FIELD_INSET, 2))
    }
}

/// desired_width() measures the text area in egui, not the whole field.
pub(crate) fn field_width(outer: f32) -> f32 {
    (outer - f32::from(FIELD_INSET) * 2.).max(1.)
}
