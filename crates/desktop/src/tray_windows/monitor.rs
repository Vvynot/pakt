//! Keep the notification panel independent of repaint frequency and packet history.
//! The decoder owns the hot path. The UI only takes a bounded snapshot (or reuses
//! its last one while the decoder has the lock).
use crate::live_telemetry::{
    LiveTelemetry, TelemetrySnapshot, TimelineBin, WatchLiveSample, WatchRule, WATCH_SPARK_SLOTS,
};
use protocol_analyzer_core::{ObservedFrame, PacketDirection};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Instant,
};

pub(crate) type SharedMonitor = Arc<parking_lot::Mutex<Monitor>>;
pub(super) const SECONDS: usize = 60;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Readout {
    pub seconds: u64,
    pub frames: u64,
    pub up: u64,
    pub down: u64,
    pub other: u64,
    pub peak: u64,
    pub dropped: u64,
    pub history: VecDeque<TimelineBin>,
    pub watches: Vec<WatchLiveSample>,
    pub details: TelemetrySnapshot,
}

impl Readout {
    pub fn idle(rules: Vec<WatchRule>) -> Self {
        Self {
            watches: rules
                .into_iter()
                .map(|rule| WatchLiveSample {
                    id: rule.id,
                    name: rule.name,
                    color_idx: rule.color_idx,
                    rule_json: rule.rule_json,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    pub fn bytes(&self) -> u64 {
        self.up.saturating_add(self.down).saturating_add(self.other)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrayTelemetry {
    pub capturing: bool,
    pub can_capture: bool,
    pub can_cycle: bool,
    pub starting: bool,
    pub stopping: bool,
    pub can_mark: bool,
    pub can_review: bool,
    pub remote_connected: bool,
    pub interface: String,
    pub generation: u64,
    pub total_frames: u64,
    pub readout: Arc<Readout>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    LastMinute,
    Mark,
    Topology,
    Diagnostics,
    ClearAlerts,
    CycleInterface,
    ResetPeak,
    FocusWatch(String),
    Unpin(String),
    PinApp(String),
    PinPeer { label: String, display: String },
    Copy(String),
}

impl Command {
    pub fn opens_workbench(&self) -> bool {
        matches!(
            self,
            Self::LastMinute | Self::Topology | Self::Diagnostics | Self::FocusWatch(_)
        )
    }
}

pub(super) fn sum(bin: &TimelineBin) -> u64 {
    bin.down_bps
        .saturating_add(bin.up_bps)
        .saturating_add(bin.other_bps)
}

pub(crate) struct Monitor {
    started: Instant,
    live: LiveTelemetry,
    rules: Vec<WatchRule>,
    data: Readout,
    watch_bytes: HashMap<String, [u64; 3]>,
    current: TimelineBin,
    stopped: bool,
}

impl Monitor {
    pub fn start(rules: Vec<WatchRule>) -> SharedMonitor {
        let mut monitor = Self {
            started: Instant::now(),
            live: LiveTelemetry::new(),
            rules: Vec::new(),
            data: Readout::default(),
            watch_bytes: HashMap::new(),
            current: TimelineBin::default(),
            stopped: false,
        };
        monitor.set_rules(rules);
        Arc::new(parking_lot::Mutex::new(monitor))
    }

    fn set_rules(&mut self, rules: Vec<WatchRule>) {
        if self.rules == rules {
            return;
        }
        self.live.set_watches(&rules);
        self.watch_bytes
            .retain(|id, _| rules.iter().any(|r| r.id == *id));
        let old = std::mem::take(&mut self.data.watches);
        self.data.watches = rules
            .iter()
            .map(|rule| WatchLiveSample {
                name: rule.name.clone(),
                id: rule.id.clone(),
                rule_json: rule.rule_json.clone(),
                color_idx: rule.color_idx,
                ..old
                    .iter()
                    .find(|w| w.id == rule.id)
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        self.rules = rules;
    }

    pub fn observe(&mut self, frames: &[ObservedFrame]) {
        self.advance(self.started.elapsed().as_secs());
        let (errors, warnings) = self.live.error_warn_totals();
        self.live.observe_batch(frames);
        let (new_errors, new_warnings) = self.live.error_warn_totals();
        self.current.errors = self
            .current
            .errors
            .saturating_add(new_errors.saturating_sub(errors).min(u32::MAX as u64) as u32);
        self.current.warnings = self
            .current
            .warnings
            .saturating_add(new_warnings.saturating_sub(warnings).min(u32::MAX as u64) as u32);
        for frame in frames {
            let len = u64::from(frame.observation.original_len);
            let (total, rate) = match frame.direction {
                Some(PacketDirection::Inbound) => (&mut self.data.down, &mut self.current.down_bps),
                Some(PacketDirection::Outbound) => (&mut self.data.up, &mut self.current.up_bps),
                None => (&mut self.data.other, &mut self.current.other_bps),
            };
            *total = total.saturating_add(len);
            *rate = rate.saturating_add(len);
        }
        self.data.frames = self.data.frames.saturating_add(frames.len() as u64);
        self.current.pps = self.current.pps.saturating_add(frames.len() as u64);
    }

    fn finish_second(&mut self) {
        self.data.peak = self.data.peak.max(sum(&self.current));
        if self.data.history.len() == SECONDS {
            self.data.history.pop_front();
        }
        self.data
            .history
            .push_back(std::mem::take(&mut self.current));
        for (id, down, up, other, frames, errors) in self.live.watch_totals() {
            let Some(watch) = self.data.watches.iter_mut().find(|w| w.id == id) else {
                continue;
            };
            let total = down.saturating_add(up).saturating_add(other);
            let [last_down, last_up, last_other] = self
                .watch_bytes
                .insert(id, [down, up, other])
                .unwrap_or_default();
            watch.down_bps = down.saturating_sub(last_down);
            watch.up_bps = up.saturating_sub(last_up);
            watch.other_bps = other.saturating_sub(last_other);
            let rate = total.saturating_sub(watch.total_bytes);
            watch.pps = frames.saturating_sub(watch.total_frames);
            watch.total_bytes = total;
            watch.total_frames = frames;
            watch.errors = errors;
            if watch.sparkline.len() == WATCH_SPARK_SLOTS {
                watch.sparkline.remove(0);
            }
            watch.sparkline.push(rate);
        }
    }

    fn advance(&mut self, second: u64) {
        if self.stopped || second <= self.data.seconds {
            return;
        }
        // Complete the active bin, then account for silent seconds. Bound the work
        // even if Windows just resumed from a long sleep.
        let elapsed = second - self.data.seconds;
        for _ in 0..elapsed.min(SECONDS as u64 + 1) {
            self.finish_second();
        }
        self.data.seconds = second;
    }

    pub fn snapshot(&mut self, rules: Vec<WatchRule>, capturing: bool) -> Readout {
        self.advance(self.started.elapsed().as_secs());
        if !capturing && !self.stopped {
            if self.current.pps > 0 || self.current.marked {
                self.finish_second();
            }
            self.stopped = true;
        }
        self.set_rules(rules);
        let mut out = self.data.clone();
        out.details = self.live.snapshot();
        out
    }

    pub fn mark(&mut self) {
        self.advance(self.started.elapsed().as_secs());
        self.current.marked = true;
    }

    pub fn reset_peak(&mut self) {
        self.data.peak = 0;
    }

    // The Windows backend reports these counters once, with the terminal event.
    // Clearing the panel must not erase the capture's quality report.
    pub fn record_drops(&mut self, kernel: u64, queue: u64) {
        self.data.dropped = kernel.saturating_add(queue);
    }

    pub fn clear_alerts(&mut self) {
        self.data.dropped = 0;
        self.live.clear_alerts();
        for bin in self
            .data
            .history
            .iter_mut()
            .chain(std::iter::once(&mut self.current))
        {
            bin.errors = 0;
            bin.warnings = 0;
        }
        for watch in &mut self.data.watches {
            watch.errors = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_telemetry::{app_watch, peer_watch, WatchPred};
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation,
    };

    fn sample(direction: Option<PacketDirection>, port: u16) -> ObservedFrame {
        // Synthetic raw-IP data, including the same kind of direction and attribution
        // evidence supplied by the Windows decoder. No live device or socket.
        let mut data = vec![0; 40];
        data[0] = 0x45;
        data[3] = 40;
        data[8] = 64;
        data[9] = 6;
        data[12..16].copy_from_slice(&[192, 0, 2, 1]);
        data[16..20].copy_from_slice(&[198, 51, 100, 7]);
        data[20..22].copy_from_slice(&41000u16.to_be_bytes());
        data[22..24].copy_from_slice(&port.to_be_bytes());
        data[32] = 0x50;
        data[33] = 0x04;
        ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(500),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                section: 0,
                interface_id: 0,
                linktype: 101,
                original_len: 40,
                data,
            },
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(7),
                    name: Some("Example".into()),
                }),
                effective_process: None,
            }),
            direction,
        }
    }

    #[test]
    fn only_outbound_wire_lengths_feed_the_upload_rate() {
        use crate::live_telemetry::display::speed;
        let monitor = Monitor::start(Vec::new());
        let mut m = monitor.lock();
        assert!(m.data.history.is_empty());
        let mut frames = (0..25)
            .map(|_| sample(Some(PacketDirection::Outbound), 443))
            .collect::<Vec<_>>();
        // The reported length survives snapshot truncation.
        frames[0].observation.data.truncate(24);
        frames.push(sample(Some(PacketDirection::Inbound), 443));
        frames.push(sample(Some(PacketDirection::Inbound), 443));
        frames.push(sample(None, 443));
        m.observe(&frames);
        m.advance(1);
        let first = m.data.history[0];
        assert_eq!(
            (first.up_bps, first.down_bps, first.other_bps),
            (1_000, 80, 40)
        );
        assert_eq!((first.pps, sum(&first)), (28, 1_120));
        assert_eq!(speed(first.up_bps), "1 KB/s");
        m.advance(2);
        assert_eq!(m.data.history[1], TimelineBin::default());
        assert_eq!(speed(m.data.history[1].up_bps), "0 B/s");
        assert_eq!(m.data.up, 1_000);
    }

    #[test]
    fn live_evidence_drives_direction_topology_alarms_and_watch_totals() {
        let rules = vec![
            app_watch("Example", 0).unwrap(),
            peer_watch("198.51.100.7:443", "site.test", 1).unwrap(),
        ];
        let monitor = Monitor::start(rules.clone());
        let mut m = monitor.lock();
        m.observe(&[
            sample(Some(PacketDirection::Outbound), 443),
            sample(Some(PacketDirection::Inbound), 80),
            sample(None, 80),
        ]);
        m.mark();
        m.advance(1);
        let readout = m.snapshot(rules.clone(), true);
        assert_eq!(
            (readout.down, readout.up, readout.other, readout.frames),
            (40, 40, 40, 3)
        );
        assert_eq!(readout.bytes(), 120);
        assert_eq!(readout.peak, 120);
        assert_eq!(readout.history.len(), 1);
        let bin = &readout.history[0];
        assert_eq!((sum(bin), bin.pps, bin.marked), (120, 3, true));
        assert_eq!(readout.details.errors.tcp_rst, 3);
        assert!(readout.details.top_apps.iter().any(|a| a.name == "Example"));
        assert!(!readout.details.links.is_empty());
        let app = &readout.watches[0];
        assert_eq!(
            (app.down_bps, app.up_bps, app.other_bps, app.pps),
            (40, 40, 40, 3)
        );
        assert_eq!(app.total_frames, 3);
        assert_eq!(readout.watches[1].total_frames, 1);
        assert_eq!(readout.watches[1].name, "site.test");
        assert_eq!(readout.watches[1].sparkline, [40]);
        m.clear_alerts();
        m.reset_peak();
        let cleared = m.snapshot(vec![rules[1].clone()], true);
        assert_eq!(cleared.details.errors.total(), 0);
        assert_eq!(cleared.peak, 0);
        assert!(cleared.history[0].marked);
        assert_eq!(cleared.history[0].warnings + cleared.history[0].errors, 0);
        assert_eq!(cleared.watches[0].total_bytes, 40);
        assert_eq!(cleared.watches[0].errors, 0);
        assert_eq!(cleared.frames, 3);
        m.observe(&[sample(Some(PacketDirection::Outbound), 443)]);
        m.advance(2);
        let previous = &m.data.watches[0];
        assert_eq!(
            (previous.up_bps, previous.down_bps, previous.total_bytes),
            (40, 0, 80)
        );
        assert_eq!(m.watch_bytes.len(), 1);
        m.set_rules(vec![]);
        assert!(m.watch_bytes.is_empty());
    }

    #[test]
    fn silent_seconds_sleep_and_stop_do_not_replay_a_previous_rate() {
        let monitor = Monitor::start(vec![app_watch("Example", 0).unwrap()]);
        let mut m = monitor.lock();
        m.observe(&[sample(Some(PacketDirection::Outbound), 443)]);
        m.advance(60);
        assert_eq!(m.data.history.len(), 60);
        assert_eq!(m.data.history.front().unwrap().up_bps, 40);
        assert_eq!(m.data.history.back().unwrap().up_bps, 0);
        assert_eq!(m.data.watches[0].sparkline.len(), WATCH_SPARK_SLOTS);
        m.advance(10_000_000);
        assert_eq!(m.data.history.len(), 60);
        assert!(m.data.history.iter().all(|b| *b == TimelineBin::default()));
        m.observe(&[sample(Some(PacketDirection::Inbound), 80)]);
        let stopped = m.snapshot(vec![], false);
        assert_eq!(stopped.history.back().unwrap().down_bps, 40);
        m.advance(20_000_000);
        assert_eq!(m.snapshot(vec![], false), stopped);
        assert_eq!(Monitor::start(vec![]).lock().data, Readout::default());
    }

    #[test]
    fn topology_pin_preserves_ipv6_port_and_rejects_missing_identity() {
        assert!(app_watch(" ", 0).is_none());
        assert!(peer_watch("not-an-address", "", 0).is_none());
        let rule = peer_watch("[2001:db8::1]:443", "", 1).unwrap();
        let terms = rule
            .matcher
            .groups
            .iter()
            .flatten()
            .flatten()
            .collect::<Vec<_>>();
        assert!(terms.iter().any(|t| t.pred == WatchPred::Port(443)));
        assert!(terms
            .iter()
            .any(|t| t.pred == WatchPred::Host("2001:db8::1".into())));
        assert!(peer_watch("[2001:db8::1]", "", 0).is_some());
    }
}
