//! Opt-in native workbench exercise for a generated mixed-protocol PCAP.
//! Measures UI submission and separately observes later query completion.
//! Deliberately no paths for starting capture, contacting a server or saving.
use super::*;
use std::time::{Duration, Instant};

const EVENTS: usize = 72;
const FILTERS: usize = 24;
const FRAMES: usize = 36;
const PROTOCOLS: [&str; 3] = ["TCP", "ARP", "UDP"];

#[derive(Default)]
pub(super) struct Exercise {
    phase: usize,
    started: Option<Instant>,
    previous: Option<Instant>,
    before: (f64, f64),
    packet_ids: Vec<u64>,
    ready: bool,
    error: Option<&'static str>,
    done: bool,
}

impl Exercise {
    pub(super) fn inject(
        &mut self,
        app: &Analyzer,
        ctx: &egui::Context,
        input: &mut egui::RawInput,
    ) {
        if !self.ready || self.done || self.phase >= EVENTS || self.started.is_some() {
            return;
        }
        let Some(area) = topology_ui::lens::chart_rect(ctx) else {
            self.error = Some("missing timeline surface");
            return;
        };
        let at = area.lerp_inside(egui::vec2(0.64, 0.50));
        let now = Instant::now();
        if let Some(last) = self.previous.replace(now) {
            eprintln!(
                "INTERACTION sample=frame_interval ms={:.4}",
                now.duration_since(last).as_secs_f64() * 1000.
            );
        }
        self.started = Some(now);
        self.before = app.view;
        input.events.push(egui::Event::PointerMoved(at));
        let wheel = |x, y| egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(x, y),
            modifiers: egui::Modifiers::NONE,
        };
        let sign = if self.phase % 8 < 4 { 1.0 } else { -1.0 };
        input.events.push(match self.phase {
            0..=23 => egui::Event::Zoom(if self.phase == 0 {
                3.0
            } else if sign > 0.0 {
                1.056
            } else {
                1.0 / 1.056
            }),
            24..=47 => wheel(0., 24. * sign),
            _ => wheel(13. * sign, 0.),
        });
    }
    pub(super) fn before(&mut self, app: &mut Analyzer, ctx: &egui::Context) {
        if !self.ready || self.done || self.phase < EVENTS || self.started.is_some() {
            return;
        }
        let Some(v) = app.viewport_provider.as_ref() else {
            self.error = Some("missing page provider");
            return;
        };
        if self.phase < EVENTS + FILTERS {
            let proto = PROTOCOLS[(self.phase - EVENTS) % 3];
            self.started = Some(Instant::now());
            app.switch_to_packets(ctx);
            app.apply_packet_filters(
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Protocol(proto.into()),
                    }],
                )
                .unwrap(),
            );
            workbench_integration::sync_packet_filter(
                ctx,
                app.session_generation,
                &app.packet_filters,
            );
        } else if self.phase < EVENTS + FILTERS + FRAMES {
            if self.packet_ids.is_empty() {
                self.packet_ids = v.rows.iter().take(8).map(|r| r.packet_id).collect();
                if self.packet_ids.len() < 8 {
                    self.error = Some("packet page too small");
                    return;
                }
            }
            let i = self.phase - EVENTS - FILTERS;
            let id = self.packet_ids[i % 8];
            self.started = Some(Instant::now());
            app.activate_frame((id - 1) as usize);
        }
    }
    pub(super) fn after(
        &mut self,
        app: &Analyzer,
        ctx: &egui::Context,
    ) -> Result<bool, &'static str> {
        if self.done {
            return Ok(true);
        }
        if let Some(error) = self.error {
            return Err(error);
        }
        self.ready = true;
        ctx.request_repaint();
        let Some(begin) = self.started else {
            return Ok(false);
        };
        if begin.elapsed() > Duration::from_secs(45) {
            return Err("gesture or query did not settle");
        }
        let Some(v) = app.viewport_provider.as_ref() else {
            return Err("missing page provider");
        };
        if v.error.is_some() || v.filter_error.is_some() {
            return Err("page provider reported an error");
        }
        let label = if self.phase < EVENTS {
            if self.before == app.view {
                return Err("navigation produced no response");
            }
            match self.phase {
                0..=23 => "pinch_submit",
                24..=47 => "wheel_submit",
                _ => "pan_submit",
            }
        } else if self.phase < EVENTS + FILTERS {
            let proto = PROTOCOLS[(self.phase - EVENTS) % 3];
            if v.rows_pending()
                || v.rows.is_empty()
                || v.local_packet_count().is_none()
                || v.rows.iter().any(|r| r.protocol != proto)
            {
                return Ok(false);
            }
            "filter_count_and_page"
        } else {
            let i = self.phase - EVENTS - FILTERS;
            let id = self.packet_ids[i % 8];
            if !v.detail.as_ref().is_some_and(|d| {
                d.row.packet_id == id
                    && !d.raw.is_empty()
                    && v.rows
                        .iter()
                        .any(|row| crate::remote::range_view::detail_matches_row(d, row))
            }) {
                return Ok(false);
            }
            if i < 8 {
                "first_frame"
            } else {
                "repeat_frame"
            }
        };
        eprintln!(
            "INTERACTION sample={} index={} ms={:.4}",
            label,
            self.phase,
            begin.elapsed().as_secs_f64() * 1000.
        );
        self.phase += 1;
        self.started = None;
        self.done = self.phase == EVENTS + FILTERS + FRAMES;
        Ok(self.done)
    }
}
