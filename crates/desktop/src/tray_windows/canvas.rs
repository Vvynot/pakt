//! Draw in logical units onto one opaque, antialiased bitmap. Win32 presents the
//! complete frame in a single blit. The renderer also works in headless tests.
use ab_glyph::{point, Font, FontArc, ScaleFont};
use std::sync::OnceLock;
use tiny_skia::{
    Color, FillRule, LineCap, LineJoin, Paint, Path, PathBuilder, Pixmap, Stroke, Transform,
};

pub(super) type Rect = [f32; 4];
pub(super) type Ink = u32;

#[derive(Clone, Copy)]
pub(super) enum Align {
    Left,
    Center,
    Right,
}

pub(super) fn color(rgb: Ink, alpha: u8) -> Color {
    Color::from_rgba8((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8, alpha)
}

pub(super) fn mix(a: Ink, b: Ink, percent: u32) -> Ink {
    let channel = |shift: u32| {
        (((a >> shift) & 255u32) * (100 - percent) + ((b >> shift) & 255u32) * percent) / 100u32
    };
    (channel(16) << 16) | (channel(8) << 8) | channel(0)
}

struct Faces {
    regular: FontArc,
    bold: FontArc,
    cjk: FontArc,
    cjk_bold: FontArc,
}

fn faces() -> &'static Faces {
    static CACHE: OnceLock<Faces> = OnceLock::new();
    CACHE.get_or_init(|| {
        let dir = crate::platform::windows_fonts_dir(std::env::var_os("WINDIR"));
        let load = |name: &str| {
            let data = crate::platform::load_system_font(dir.join(name), 0)?;
            FontArc::try_from_vec(data.font.into_owned()).ok()
        };
        let regular = load("segoeui.ttf").unwrap_or_else(|| {
            FontArc::try_from_slice(include_bytes!(
                "../../assets/source-serif-4/SourceSerif4-Regular.ttf"
            ))
            .expect("bundled Latin font")
        });
        let bold = load("seguisb.ttf").unwrap_or_else(|| regular.clone());
        let cjk = crate::platform::WINDOWS_CJK_FONT_CANDIDATES
            .iter()
            .find_map(|(name, _)| load(name))
            .unwrap_or_else(|| {
                FontArc::try_from_slice(include_bytes!(
                    "../../assets/droid/DroidSansFallbackFull.ttf"
                ))
                .expect("bundled CJK font")
            });
        let cjk_bold = load("msyhbd.ttc").unwrap_or_else(|| cjk.clone());
        Faces {
            regular,
            bold,
            cjk,
            cjk_bold,
        }
    })
}

fn font_for(c: char, bold: bool) -> &'static FontArc {
    let fonts = faces();
    let latin = if bold { &fonts.bold } else { &fonts.regular };
    if latin.glyph_id(c).0 != 0 {
        latin
    } else if bold {
        &fonts.cjk_bold
    } else {
        &fonts.cjk
    }
}

fn scaled(font: &FontArc, em: f32) -> impl ScaleFont<&FontArc> {
    font.as_scaled(em * font.height_unscaled() / font.units_per_em().unwrap_or(1000.0))
}

pub(super) struct Canvas {
    pub image: Pixmap,
    pub scale: f32,
}

impl Canvas {
    pub fn new(w: i32, h: i32, bg: Ink) -> Option<Self> {
        let mut image = Pixmap::new(w.try_into().ok()?, h.try_into().ok()?)?;
        image.fill(color(bg, 255));
        Some(Self {
            image,
            scale: w as f32 / 400.0,
        })
    }

    pub fn fill(&mut self, path: &Path, ink: Ink, alpha: u8) {
        let mut paint = Paint::default();
        paint.set_color(color(ink, alpha));
        self.fill_paint(path, &paint);
    }

    pub fn fill_paint(&mut self, path: &Path, paint: &Paint<'_>) {
        self.image.fill_path(
            path,
            paint,
            FillRule::Winding,
            Transform::from_scale(self.scale, self.scale),
            None,
        );
    }

    pub fn stroke(&mut self, path: &Path, ink: Ink, width: f32) {
        let mut paint = Paint::default();
        paint.set_color(color(ink, 255));
        let stroke = Stroke {
            width,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Default::default()
        };
        self.image.stroke_path(
            path,
            &paint,
            &stroke,
            Transform::from_scale(self.scale, self.scale),
            None,
        );
    }

    pub fn rect(&mut self, [x, y, w, h]: Rect, radius: f32, fill: Ink, border: Ink) {
        let r = radius.min(w / 2.).min(h / 2.);
        let (right, bottom) = (x + w, y + h);
        let mut p = PathBuilder::new();
        p.move_to(x + r, y);
        p.line_to(right - r, y);
        p.quad_to(right, y, right, y + r);
        p.line_to(right, bottom - r);
        p.quad_to(right, bottom, right - r, bottom);
        p.line_to(x + r, bottom);
        p.quad_to(x, bottom, x, bottom - r);
        p.line_to(x, y + r);
        p.quad_to(x, y, x + r, y);
        p.close();
        if let Some(path) = p.finish() {
            self.fill(&path, fill, 255);
            if border != fill {
                self.stroke(&path, border, 0.8);
            }
        }
    }

    pub fn dot(&mut self, x: f32, y: f32, r: f32, ink: Ink) {
        if let Some(p) = PathBuilder::from_circle(x, y, r) {
            self.fill(&p, ink, 255);
        }
    }

    pub fn line(&mut self, coords: &[(f32, f32)], ink: Ink, width: f32) {
        let Some(&(x, y)) = coords.first() else {
            return;
        };
        let mut p = PathBuilder::new();
        p.move_to(x, y);
        for &(x, y) in &coords[1..] {
            p.line_to(x, y);
        }
        if let Some(p) = p.finish() {
            self.stroke(&p, ink, width);
        }
    }

    pub fn measure(&self, text: &str, em: f32, bold: bool) -> f32 {
        text.chars()
            .take(128)
            .map(|ch| {
                let font = font_for(ch, bold);
                scaled(font, em).h_advance(font.glyph_id(ch))
            })
            .sum()
    }

    // Elide at a codepoint boundary, and never let glyphs bleed into neighbouring controls.
    pub fn text(
        &mut self,
        [x, y, w, h]: Rect,
        raw: &str,
        size: f32,
        bold: bool,
        ink: Ink,
        align: Align,
    ) {
        let mut text = raw
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect::<String>();
        let mut width = self.measure(&text, size, bold);
        if width > w {
            let dots = self.measure("…", size, bold);
            while width + dots > w {
                let Some(c) = text.pop() else { return };
                let f = font_for(c, bold);
                width -= scaled(f, size).h_advance(f.glyph_id(c));
            }
            text.push('…');
            width += dots;
        }
        let start = match align {
            Align::Left => x,
            Align::Center => x + (w - width) / 2.,
            Align::Right => x + w - width,
        };
        let s = self.scale;
        let mut dx = (start * s).round();
        let (stride, height) = (self.image.width() as i32, self.image.height() as i32);
        let left = (x * s).round().max(0.) as i32;
        let right = (((x + w) * s).round() as i32).min(stride);
        let top = (y * s).round().max(0.) as i32;
        let bottom = (((y + h) * s).round() as i32).min(height);
        let data = self.image.data_mut();
        let rgb = [(ink >> 16) as u8, (ink >> 8) as u8, ink as u8];
        for ch in text.chars() {
            let face = font_for(ch, bold);
            let font = scaled(face, size * s);
            let baseline = ((y + h / 2.) * s + (font.ascent() + font.descent()) / 2.).round();
            let mut glyph = font.scaled_glyph(ch);
            glyph.position = point(dx, baseline);
            dx += font.h_advance(glyph.id);
            if let Some(outline) = font.outline_glyph(glyph) {
                let origin = outline.px_bounds().min;
                outline.draw(|u, v, coverage| {
                    let (px, py) = (origin.x as i32 + u as i32, origin.y as i32 + v as i32);
                    if px < left || px >= right || py < top || py >= bottom {
                        return;
                    }
                    let start = ((py * stride + px) * 4) as usize;
                    for (dst, src) in data[start..start + 3].iter_mut().zip(rgb) {
                        *dst = (*dst as f32 + (src as f32 - *dst as f32) * coverage.clamp(0., 1.))
                            .round() as u8;
                    }
                });
            }
        }
    }
}
