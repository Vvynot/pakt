//! 400-DIP quick monitor. Draw and register hit targets in the same pass, so a
//! click always refers to the item the user saw, even as the top talkers change.
use super::{
    canvas::{
        mix,
        Align::{Center, Left, Right},
        Canvas, Ink, Rect,
    },
    format_frames_total, format_rate_pps,
    monitor::{sum, Command, TrayTelemetry, SECONDS},
    PixelRect, TrayAction,
};
use crate::i18n::{t, Language};
use crate::live_telemetry::display::{directional_rates, format_bytes as bytes, speed};
use crate::live_telemetry::{friendly_process_name, TimelineBin, MAX_STATUS_WATCHES};
use tiny_skia::{PathBuilder, Pixmap};

mod history;
mod sections;
#[cfg(test)]
mod tests;

const BACKGROUND: Ink = 0xebeaea;
const CARD: Ink = 0xf8f8f9;
const BORDER: Ink = 0xd6d8dc;
const DIVIDER: Ink = 0xe6e7eb;
const TEXT: Ink = 0x232b39;
const MUTED: Ink = 0x616d80;
const SECONDARY: Ink = 0x758196;
const BLUE: Ink = 0x087bff;
const GREEN: Ink = 0x00a977;
const RED: Ink = 0xe32d32;
const AMBER: Ink = 0xc67408;
const PLOT: Rect = [24., 162., 352., 62.];

#[derive(Clone, PartialEq, Eq, Debug)]
enum Hit {
    Dispatch(TrayAction),
    Copy,
    Pin,
    Collapse,
    Packets(bool),
}

#[derive(Default)]
pub(super) struct Panel {
    generation: u64,
    zones: Vec<(PixelRect, Hit)>,
    plot: PixelRect,
    hover: Option<Hit>,
    focus: Option<Hit>,
    pressed: Option<Hit>,
    scrub: Option<usize>,
    pub pinned: bool,
    packets: bool,
    collapsed: bool,
    copy: Option<TrayAction>,
    copied_at: Option<std::time::Instant>,
}

impl Panel {
    fn watch_height(t: &TrayTelemetry) -> i32 {
        let rows = t.readout.watches.len().min(MAX_STATUS_WATCHES);
        if rows == 0 {
            58
        } else {
            28 + rows as i32 * 30
        }
    }

    fn topology_height(&self) -> i32 {
        if self.collapsed {
            30
        } else {
            108
        }
    }

    fn health_height(t: &TrayTelemetry) -> i32 {
        let d = &t.readout.details;
        if d.total_error_frames > 0
            || d.severe_errors.total() > 0
            || t.readout.dropped > 0
            || d.recent_alerts.iter().any(|a| a.severity >= 2)
        {
            64 + 20 * d.recent_alerts.len().min(2) as i32
        } else {
            30
        }
    }

    pub fn size(&self, t: &TrayTelemetry, dpi: i32, work: PixelRect) -> (i32, i32, i32) {
        let h = 280 + Self::watch_height(t) + self.topology_height() + Self::health_height(t);
        let scale = dpi.clamp(96, 384) as f32 / 96.;
        let margin = (8. * scale).round() as i32;
        let scale = scale
            .min((work.width() - margin * 2).max(1) as f32 / 400.)
            .min((work.height() - margin * 2).max(1) as f32 / h as f32);
        (
            (400. * scale).round().max(1.) as i32,
            (h as f32 * scale).round().max(1.) as i32,
            margin,
        )
    }

    fn hit(&self, x: i32, y: i32) -> Option<Hit> {
        self.zones
            .iter()
            .find(|(r, _)| r.contains(x, y))
            .map(|(_, hit)| hit.clone())
    }

    pub fn pointer(&mut self, x: i32, y: i32) -> bool {
        let next = self.hit(x, y);
        let slot = self.plot.contains(x, y).then(|| {
            ((x - self.plot.left) as usize * SECONDS / self.plot.width().max(1) as usize)
                .min(SECONDS - 1)
        });
        let changed = next != self.hover || slot != self.scrub || self.focus.is_some();
        self.hover = next;
        self.focus = None;
        self.scrub = slot;
        changed
    }

    pub fn interactive(&self) -> bool {
        self.hover.is_some()
    }

    pub fn reset_input(&mut self) {
        self.hover = None;
        self.scrub = None;
        self.focus = None;
        self.pressed = None;
    }

    pub fn cancel_press(&mut self) {
        self.pressed = None;
    }

    pub fn press(&mut self, x: i32, y: i32) {
        self.pressed = self.hit(x, y);
    }

    pub fn release(&mut self, x: i32, y: i32) -> Option<TrayAction> {
        let target = self.pressed.take()?;
        if self.hit(x, y).as_ref() == Some(&target) {
            self.activate(target)
        } else {
            None
        }
    }

    pub fn key(&mut self, key: usize, shift: bool) -> Option<TrayAction> {
        if self.zones.is_empty() {
            return None;
        }
        let n = self.zones.len();
        match key {
            9 | 37..=40 => {
                let backward = key == 37 || key == 38 || (key == 9 && shift);
                let idx = self
                    .zones
                    .iter()
                    .position(|(_, hit)| Some(hit) == self.focus.as_ref());
                let next = if backward {
                    (idx.unwrap_or(0) + n - 1) % n
                } else {
                    idx.map_or(0, |v| (v + 1) % n)
                };
                self.focus = Some(self.zones[next].1.clone());
                self.hover = None;
                self.scrub = None;
                None
            }
            13 | 32 => {
                let hit = self.focus.clone()?;
                if self.zones.iter().any(|(_, z)| hit == *z) {
                    self.activate(hit)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn activate(&mut self, hit: Hit) -> Option<TrayAction> {
        match hit {
            Hit::Dispatch(action) => return Some(action),
            Hit::Copy => {
                self.copied_at = Some(std::time::Instant::now());
                return self.copy.clone();
            }
            Hit::Pin => self.pinned = !self.pinned,
            Hit::Collapse => self.collapsed = !self.collapsed,
            Hit::Packets(packets) => self.packets = packets,
        }
        None
    }

    pub fn render(
        &mut self,
        t: &TrayTelemetry,
        lang: Language,
        quitting: bool,
        width: i32,
        height: i32,
    ) -> Option<Pixmap> {
        let canvas = Canvas::new(width, height, BACKGROUND)?;
        if self.generation != t.generation {
            self.generation = t.generation;
            self.reset_input();
            self.copied_at = None;
        }
        self.zones.clear();
        self.plot = physical(PLOT, canvas.scale);
        let mut ui = Dashboard {
            canvas,
            panel: self,
            t,
            lang,
        };
        ui.header(quitting);
        ui.timeline();
        let watch_h = Self::watch_height(t) as f32;
        ui.watches(252., watch_h);
        let topo_y = 260. + watch_h;
        let topo_h = ui.panel.topology_height() as f32;
        ui.topology(topo_y, topo_h);
        ui.health(topo_y + topo_h + 8.);
        Some(ui.canvas.image)
    }
}

fn physical([x, y, w, h]: Rect, s: f32) -> PixelRect {
    PixelRect {
        left: (x * s).round() as i32,
        top: (y * s).round() as i32,
        right: ((x + w) * s).round() as i32,
        bottom: ((y + h) * s).round() as i32,
    }
}

struct Dashboard<'a> {
    canvas: Canvas,
    panel: &'a mut Panel,
    t: &'a TrayTelemetry,
    lang: Language,
}

fn clock(s: u64) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn current(t: &TrayTelemetry) -> TimelineBin {
    if t.capturing {
        t.readout.history.back().copied().unwrap_or_default()
    } else {
        TimelineBin::default()
    }
}

fn summary(tlm: &TrayTelemetry, lang: Language) -> String {
    let data = &tlm.readout;
    let now = current(tlm);
    let detail = &data.details;
    let (up, down) = directional_rates(now.up_bps, now.down_bps, now.other_bps);
    let mut text = format!(
        "Pakt · {} · {}\n↑ {} ({})   ↓ {} ({})\n{} {} · {} · {} {}\n{} · {} · {} {} · {} {}",
        tlm.interface,
        clock(data.seconds),
        up,
        bytes(data.up),
        down,
        bytes(data.down),
        t(lang, "Total", "总速率"),
        speed(sum(&now)),
        format_rate_pps(now.pps as f64, lang),
        t(lang, "Peak", "峰值"),
        speed(data.peak),
        format_frames_total(tlm.total_frames, lang),
        bytes(data.bytes()),
        detail.active_flows,
        t(lang, "flows", "连接"),
        detail.errors.total(),
        t(lang, "alerts", "异常")
    );
    if data.other > 0 {
        text.push_str(&format!(
            "\n{} {} ({})",
            t(lang, "Other", "其他"),
            speed(now.other_bps),
            bytes(data.other)
        ));
    }
    if data.dropped > 0 {
        text.push_str(&format!(" · {} {}", data.dropped, t(lang, "drops", "丢包")));
    }
    text
}

impl Dashboard<'_> {
    fn tr(&self, en: &'static str, zh: &'static str) -> &'static str {
        t(self.lang, en, zh)
    }

    fn action(&self, command: Command) -> Hit {
        Hit::Dispatch(TrayAction::Monitor(self.t.generation, command))
    }

    fn zone(&mut self, rect: Rect, hit: Hit) -> bool {
        let hot =
            self.panel.hover.as_ref() == Some(&hit) || self.panel.focus.as_ref() == Some(&hit);
        self.panel
            .zones
            .push((physical(rect, self.canvas.scale), hit));
        hot
    }

    fn card(&mut self, y: f32, h: f32) {
        self.canvas.rect([12., y, 376., h], 11., CARD, BORDER);
    }

    fn header(&mut self, quitting: bool) {
        let tel = self.t;
        let live = tel.capturing;
        let (title, signal) = if quitting || tel.stopping {
            (self.tr("Stopping", "正在停止"), AMBER)
        } else if tel.starting {
            (self.tr("Starting", "正在启动"), AMBER)
        } else if live {
            (self.tr("Live Capture", "实时监控"), 0x149457)
        } else if tel.readout.frames > 0 {
            (self.tr("Stopped", "已停止"), MUTED)
        } else {
            (self.tr("Standby", "监控待机"), MUTED)
        };
        let c = &mut self.canvas;
        c.dot(18., 26., 6.5, mix(BACKGROUND, signal, 12));
        c.dot(18., 26., 3.5, signal);
        let label_w = c.measure(title, 12.5, true).ceil().max(52.);
        c.text([28., 12., label_w + 1., 28.], title, 12.5, true, TEXT, Left);
        let left = 36. + label_w;
        let iface = tel.interface.split(" (").next().unwrap_or("").trim();
        let iface = if iface.is_empty() {
            self.tr("No interface", "未选网卡")
        } else {
            iface
        };
        let arrow_space = if tel.can_cycle { 10. } else { 0. };
        let x = left.min(136.);
        let badge = [
            x,
            16.,
            (226. - x).min((self.canvas.measure(iface, 10.5, true) + 18. + arrow_space).ceil()),
            20.,
        ];
        let hover = tel.can_cycle && self.zone(badge, self.action(Command::CycleInterface));
        let fill = if hover { 0xd2e4fa } else { 0xdcdde0 };
        self.canvas.rect(badge, 6., fill, fill);
        self.canvas.text(
            [x + 4., 16., badge[2] - 8. - arrow_space, 20.],
            iface,
            10.5,
            true,
            MUTED,
            Center,
        );
        if tel.can_cycle {
            self.chevron(x + badge[2] - 9., 26., true, MUTED);
        }
        self.canvas
            .rect([232., 16., 56., 20.], 6., 0xdcdde0, 0xdcdde0);
        self.canvas.text(
            [233., 16., 54., 20.],
            &clock(tel.readout.seconds),
            10.6,
            true,
            MUTED,
            Center,
        );
        self.panel.copy = Some(TrayAction::Monitor(
            tel.generation,
            Command::Copy(summary(tel, self.lang)),
        ));
        let copied = self
            .panel
            .copied_at
            .is_some_and(|time| time.elapsed().as_millis() < 1500);
        for (x, hit, selected) in [
            (292., Hit::Copy, copied),
            (318., Hit::Pin, self.panel.pinned),
        ] {
            let r = [x, 15., 22., 22.];
            let hover = self.zone(r, hit.clone());
            self.canvas.rect(
                r,
                11.,
                if selected || hover { 0xdfeefe } else { CARD },
                if hover || selected { BLUE } else { BORDER },
            );
            let ink = if selected { BLUE } else { MUTED };
            if hit == Hit::Pin {
                self.draw_pin(x + 11., 26., ink);
            } else if copied {
                self.canvas
                    .line(&[(x + 6., 26.), (x + 10., 30.), (x + 16., 22.)], GREEN, 1.5);
            } else {
                self.canvas.rect([x + 9., 20., 6.5, 8.], 1., CARD, ink);
                self.canvas.rect([x + 6., 23., 6.5, 8.], 1., CARD, ink);
            }
        }
        let quit = [344., 15., 44., 22.];
        let hot = !quitting && self.zone(quit, Hit::Dispatch(TrayAction::Quit));
        self.canvas.rect(
            quit,
            11.,
            if hot { 0xffdddd } else { CARD },
            if hot { RED } else { BORDER },
        );
        let exit_label = if quitting {
            self.tr("Exiting", "退出中")
        } else {
            self.tr("Quit", "退出")
        };
        self.canvas.text(
            quit,
            exit_label,
            10.5,
            true,
            if hot { RED } else { MUTED },
            Center,
        );
        let (primary, action, tone) = if tel.stopping || quitting {
            (
                self.tr("Stopping", "正在停止"),
                TrayAction::StopCapture,
                MUTED,
            )
        } else if live {
            (
                if tel.starting {
                    self.tr("Cancel", "取消")
                } else {
                    self.tr("Stop", "停止监控")
                },
                TrayAction::StopCapture,
                RED,
            )
        } else {
            (
                self.tr("Start", "开始监控"),
                TrayAction::StartCapture,
                GREEN,
            )
        };
        let buttons = [
            (
                self.tr("Workbench", "工作台"),
                Hit::Dispatch(TrayAction::Show),
                BLUE,
                true,
            ),
            (
                self.tr("Last 1m", "近 1 分"),
                self.action(Command::LastMinute),
                TEXT,
                tel.can_review,
            ),
            (
                self.tr("Mark", "标记"),
                self.action(Command::Mark),
                TEXT,
                tel.can_mark && live && !tel.stopping,
            ),
            (
                primary,
                Hit::Dispatch(action),
                tone,
                !quitting && !tel.stopping && (live || tel.can_capture),
            ),
        ];
        for (i, (label, hit, tone, enabled)) in buttons.into_iter().enumerate() {
            let x = 12. + i as f32 * 95.5;
            let rect = [x, 48., 89.5, 32.];
            let hot = enabled && self.zone(rect, hit);
            let ink = if enabled { tone } else { SECONDARY };
            let accent = enabled && tone != TEXT;
            let fill = if hot {
                mix(CARD, ink, 22)
            } else if accent {
                mix(BACKGROUND, ink, 12)
            } else {
                CARD
            };
            self.canvas
                .rect(rect, 8., fill, if accent || hot { ink } else { BORDER });
            let size = if self.lang.is_en() { 10.7 } else { 11.2 };
            let width = self.canvas.measure(label, size, true);
            let cx = x + (89.5 - width - 17.) / 2. + 5.5;
            self.action_icon(i, cx, 64., ink, fill);
            self.canvas.text(
                [cx + 11., 49., x + 88. - (cx + 11.), 30.],
                label,
                size,
                true,
                ink,
                Left,
            );
        }
    }

    fn chevron(&mut self, x: f32, y: f32, down: bool, ink: Ink) {
        let sign = if down { 1. } else { -1. };
        self.canvas.line(
            &[(x - 2., y - sign), (x, y + sign), (x + 2., y - sign)],
            ink,
            1.,
        );
    }

    fn draw_pin(&mut self, x: f32, y: f32, ink: Ink) {
        let c = &mut self.canvas;
        c.line(
            &[
                (x - 3., y - 5.),
                (x + 3., y - 5.),
                (x + 2., y - 4.),
                (x + 2., y - 2.),
                (x + 3.6, y),
                (x + 3.6, y + 1.),
                (x - 3.6, y + 1.),
                (x - 3.6, y),
                (x - 2., y - 2.),
                (x - 2., y - 4.),
                (x - 3., y - 5.),
            ],
            ink,
            1.,
        );
        c.line(&[(x, y + 1.), (x, y + 5.)], ink, 1.);
    }

    fn action_icon(&mut self, i: usize, x: f32, y: f32, ink: Ink, bg: Ink) {
        let c = &mut self.canvas;
        match i {
            0 => {
                c.rect([x - 5.5, y - 4.5, 11., 9.], 1.5, bg, ink);
                c.dot(x - 3., y - 2.5, 0.55, ink);
                c.dot(x - 1., y - 2.5, 0.55, ink);
            }
            1 => {
                if let Some(p) = PathBuilder::from_circle(x, y, 4.6) {
                    c.stroke(&p, ink, 1.);
                }
                c.line(&[(x, y - 2.6), (x, y), (x + 1.8, y + 2.)], ink, 1.);
                c.line(
                    &[(x - 6., y - 0.5), (x - 4.7, y + 1.), (x - 3.3, y - 0.5)],
                    ink,
                    1.,
                );
            }
            2 => {
                c.line(&[(x - 4., y + 4.5), (x - 4., y - 5.)], ink, 1.2);
                let mut p = PathBuilder::new();
                p.move_to(x - 4., y - 4.5);
                p.cubic_to(x - 1., y - 6., x + 2., y - 3., x + 5., y - 4.5);
                p.line_to(x + 5., y + 1.5);
                p.cubic_to(x + 2., y + 3., x - 1., y, x - 4., y + 1.5);
                p.close();
                if let Some(path) = p.finish() {
                    c.fill(&path, ink, 255);
                }
            }
            _ => {
                c.dot(x, y, 5.5, mix(bg, ink, 26));
                if self.t.capturing {
                    c.rect([x - 2., y - 2., 4., 4.], 0.6, ink, ink);
                } else {
                    let mut p = PathBuilder::new();
                    p.move_to(x - 1.6, y - 2.7);
                    p.line_to(x + 2.5, y);
                    p.line_to(x - 1.6, y + 2.7);
                    p.close();
                    if let Some(path) = p.finish() {
                        c.fill(&path, ink, 255);
                    }
                }
            }
        }
    }
}
