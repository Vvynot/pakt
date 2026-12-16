use super::*;
use crate::live_telemetry::display::{
    format_cumulative_totals_localized, grid_tick_label_visible, log_bps_ceiling, log_grid_ticks,
    log_pps_ceiling, log_y_norm, LOG_BPS_FLOOR, LOG_PPS_FLOOR,
};
use crate::tray_windows::canvas::color;
use tiny_skia::{GradientStop, LinearGradient, Paint, Point, SpreadMode, Transform};

impl Dashboard<'_> {
    pub(super) fn timeline(&mut self) {
        let t = self.t;
        let d = &t.readout;
        let rate = current(t);
        self.card(88., 156.);
        let peak = format!("{} {}", self.tr("Peak", "峰值"), speed(d.peak));
        let flows = format!("{} {}", d.details.active_flows, self.tr("flows", "连接"));
        let (up_rate, down_rate) = directional_rates(rate.up_bps, rate.down_bps, rate.other_bps);
        let (down_total, up_total) =
            format_cumulative_totals_localized(self.lang, d.down, d.up, d.other);
        let columns = [
            (self.tr("↑ Up", "↑ 上行"), up_rate, up_total, GREEN),
            (self.tr("↓ Down", "↓ 下行"), down_rate, down_total, BLUE),
            (
                self.tr("Total rate", "总速率"),
                speed(sum(&rate)),
                peak,
                MUTED,
            ),
            (
                self.tr("Packets", "包速率"),
                format!("{} pps", crate::theme::grouped_u64(rate.pps)),
                flows,
                MUTED,
            ),
        ];
        for (i, (label, number, caption, ink)) in columns.into_iter().enumerate() {
            let x = 25. + i as f32 * 90.;
            if i > 0 {
                self.canvas
                    .line(&[(x - 5., 96.), (x - 5., 126.)], DIVIDER, 0.65);
            }
            let hot = i == 2
                && d.peak > 0
                && self.zone([x - 2., 92., 86., 40.], self.action(Command::ResetPeak));
            self.canvas
                .text([x, 92., 81., 13.], label, 9.5, true, ink, Left);
            let size = (12.8 * (81. / self.canvas.measure(&number, 12.8, true))).clamp(9.5, 12.8);
            self.canvas
                .text([x, 104., 81., 16.], &number, size, true, TEXT, Left);
            self.canvas.text(
                [x, 119., 82., 12.],
                &caption,
                9.,
                false,
                if hot { BLUE } else { SECONDARY },
                Left,
            );
        }
        self.canvas.line(&[(22., 133.), (378., 133.)], DIVIDER, 0.8);
        let packets = self.panel.packets;
        let len = d.history.len().min(SECONDS);
        let end = if !t.capturing && d.frames > 0 {
            self.tr("At stop", "停止时")
        } else {
            self.tr("Now", "现在")
        };
        let hover = self.panel.scrub.filter(|&slot| slot >= SECONDS - len);
        if let Some(slot) = hover {
            let bin = &d.history[slot + len - SECONDS];
            let age = SECONDS - 1 - slot;
            let time = if age == 0 {
                end.to_owned()
            } else {
                format!("−{age}s")
            };
            let mut labels = vec![time];
            if bin.other_bps == 0 || bin.up_bps > 0 || bin.down_bps > 0 {
                labels.push(format!("↑ {}", speed(bin.up_bps)));
                labels.push(format!("↓ {}", speed(bin.down_bps)));
            }
            if bin.other_bps > 0 {
                labels.push(format!(
                    "{} {}",
                    self.tr("Other", "其他"),
                    speed(bin.other_bps)
                ));
            }
            labels.push(format!("{} pps", bin.pps));
            let readout = labels.join(" · ");
            self.canvas
                .text([24., 135., 274., 20.], &readout, 9.5, true, TEXT, Left);
        } else {
            self.canvas.text(
                [24., 135., 108., 20.],
                self.tr("Timeline · 60s · log", "实时时间轴 · 60s · 对数"),
                9.5,
                true,
                MUTED,
                Left,
            );
            let mut labels = if packets {
                vec![(self.tr("Packets", "包数"), BLUE)]
            } else {
                vec![
                    (self.tr("Up", "上行"), GREEN),
                    (self.tr("Down", "下行"), BLUE),
                ]
            };
            if !packets && d.history.iter().any(|b| b.other_bps > 0) {
                labels.push((self.tr("Other", "其他"), 0x8a64cb));
            }
            labels.push((self.tr("Alerts", "异常"), RED));
            let gap = 164. / labels.len() as f32;
            for (i, (label, ink)) in labels.into_iter().enumerate() {
                let x = 136. + i as f32 * gap;
                self.canvas.dot(x, 145., 2.2, ink);
                self.canvas.text(
                    [x + 6., 135., gap - 10., 20.],
                    label,
                    9.,
                    false,
                    SECONDARY,
                    Left,
                );
            }
        }
        self.canvas
            .rect([306., 136.5, 72., 17.], 5., DIVIDER, BORDER);
        for (mode, label, x) in [
            (false, self.tr("Rate", "速率"), 307.),
            (true, self.tr("Pkts", "包数"), 342.),
        ] {
            let selected = mode == packets;
            let rect = [x, 137.5, 35., 15.];
            let hot = self.zone(rect, Hit::Packets(mode));
            if selected {
                self.canvas.rect(rect, 4., 0xffffff, 0xffffff);
            }
            self.canvas.text(
                rect,
                label,
                9.,
                true,
                if hot {
                    BLUE
                } else if selected {
                    TEXT
                } else {
                    SECONDARY
                },
                Center,
            );
        }
        let [x, y, w, h] = PLOT;
        let step = w / (SECONDS - 1) as f32;
        let max = d
            .history
            .iter()
            .map(|bin| {
                if packets {
                    bin.pps
                } else {
                    bin.down_bps.max(bin.up_bps).max(bin.other_bps)
                }
            })
            .max()
            .unwrap_or(0);
        let (ceil, floor) = if packets {
            (log_pps_ceiling(max), LOG_PPS_FLOOR)
        } else {
            (log_bps_ceiling(max), LOG_BPS_FLOOR)
        };
        let mut top = None;
        for (i, (norm, label)) in log_grid_ticks(ceil, packets).into_iter().enumerate() {
            let gy = y + h * (1. - norm as f32);
            self.canvas.line(&[(x, gy), (x + w, gy)], BORDER, 0.55);
            if grid_tick_label_visible(i, gy as f64, top) {
                self.canvas
                    .text([x, gy + 1., 90., 11.], &label, 9., false, SECONDARY, Left);
                top = Some(gy as f64);
            }
        }
        self.canvas.line(&[(x, y + h), (x + w, y + h)], BORDER, 0.7);
        for (label, x, align) in [
            ("−60s", 24., Left),
            ("−30s", 174., Center),
            (end, 324., Right),
        ] {
            self.canvas
                .text([x, 226., 52., 14.], label, 9., false, SECONDARY, align);
        }
        let series = |f: fn(&TimelineBin) -> u64| {
            d.history
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    (
                        x + step * (SECONDS - len + i) as f32,
                        y + h * (1. - log_y_norm(f(b), ceil, floor) as f32),
                    )
                })
                .collect::<Vec<_>>()
        };
        if packets {
            self.series(series(|b| b.pps), BLUE, 1.7);
        } else {
            if d.history.iter().any(|b| b.other_bps > 0) {
                self.series(series(|b| b.other_bps), 0x8a64cb, 1.25);
            }
            self.series(series(|b| b.down_bps), BLUE, 1.65);
            self.series(series(|b| b.up_bps), GREEN, 1.35);
        }
        for (i, b) in d.history.iter().enumerate() {
            let px = x + step * (SECONDS - len + i) as f32;
            if b.marked {
                self.canvas.line(&[(px, y), (px, y + h)], 0x8853cf, 1.);
            }
            if b.errors > 0 || b.warnings > 0 {
                self.canvas
                    .dot(px, y + h - 2., 1.6, if b.errors > 0 { RED } else { AMBER });
            }
        }
        if let Some(slot) = hover {
            let px = x + step * slot as f32;
            self.canvas.line(&[(px, y), (px, y + h)], MUTED, 0.9);
        }
        if len == 0 {
            let label = if t.capturing {
                self.tr("Waiting for the first sample", "等待首个采样")
            } else {
                self.tr(
                    "Start monitoring to see live traffic",
                    "开始监控后查看实时流量",
                )
            };
            self.canvas
                .text([80., 183., 240., 20.], label, 10., false, MUTED, Center);
        }
    }

    // Horizontal endpoint tangents prevent overshoot at bursts and at zero.
    fn series(&mut self, points: Vec<(f32, f32)>, ink: Ink, width: f32) {
        let Some(&(first_x, first_y)) = points.first() else {
            return;
        };
        let &(last_x, last_y) = points.last().unwrap();
        if points.len() > 1 {
            let mut path = PathBuilder::new();
            path.move_to(first_x, first_y);
            for pair in points.windows(2) {
                let (ax, ay) = pair[0];
                let (bx, by) = pair[1];
                let mid = (ax + bx) * 0.5;
                path.cubic_to(mid, ay, mid, by, bx, by);
            }
            let [_, y, _, h] = PLOT;
            let line = path.clone().finish();
            path.line_to(last_x, y + h);
            path.line_to(first_x, y + h);
            path.close();
            if let Some(area) = path.finish() {
                let mut paint = Paint::default();
                if let Some(shader) = LinearGradient::new(
                    Point::from_xy(0., y),
                    Point::from_xy(0., y + h),
                    vec![
                        GradientStop::new(0., color(ink, 48)),
                        GradientStop::new(1., color(ink, 2)),
                    ],
                    SpreadMode::Pad,
                    Transform::identity(),
                ) {
                    paint.shader = shader;
                    self.canvas.fill_paint(&area, &paint);
                }
            }
            if let Some(line) = line {
                self.canvas.stroke(&line, ink, width);
            }
        }
        if let Some(p) = PathBuilder::from_circle(last_x, last_y, 5.) {
            self.canvas.fill(&p, ink, 28);
        }
        self.canvas.dot(last_x, last_y, 2.3, ink);
    }
}
