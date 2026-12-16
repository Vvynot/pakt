//! Bridge between the Win32 notification panel and the existing workbench actions.
use super::*;
use crate::tray_windows::{Command, Readout, TrayTelemetry};
use std::time::Instant;

#[derive(Default)]
pub(super) struct Cache {
    sampled: Option<Instant>,
    last: TrayTelemetry,
}

impl SharedAnalyzer {
    pub(super) fn build_windows_tray_telemetry(
        &mut self,
        ctx: &egui::Context,
        capturing: bool,
    ) -> TrayTelemetry {
        let local = &self.local;
        let cache = &mut self.windows_tray_cache;
        let generation = local.session_generation;
        let interface = &local.capture.interface;
        let remote_connected = local.remote.is_connected();
        let phase = local.capture.phase();
        let starting = phase == platform::CapturePhase::Starting;
        let stopping = capturing
            && matches!(
                phase,
                platform::CapturePhase::Stopping | platform::CapturePhase::Idle
            );
        let can_capture = local.capture.capabilities().available && !interface.is_empty();
        let can_cycle = !capturing && local.capture.interfaces.len() > 1;
        let last = &cache.last;
        if last.generation == generation
            && last.interface == *interface
            && last.starting == starting
            && last.stopping == stopping
            && last.can_cycle == can_cycle
            && last.capturing == capturing
            && last.can_capture == can_capture
            && last.remote_connected == remote_connected
            && cache
                .sampled
                .is_some_and(|t| t.elapsed() < Duration::from_millis(250))
        {
            return last.clone();
        }
        let rules = local.compiled_status_watches();
        let readout = if let Some(monitor) = &local.windows_monitor {
            let Some(mut monitor) = monitor.try_lock() else {
                ctx.request_repaint_after(Duration::from_millis(30));
                if last.generation == generation && last.capturing == capturing {
                    return last.clone();
                }
                return TrayTelemetry {
                    generation,
                    capturing,
                    can_capture,
                    interface: interface.clone(),
                    remote_connected,
                    ..Default::default()
                };
            };
            monitor.snapshot(rules, capturing)
        } else {
            // A file opened for review is never a live rate source.
            Readout::idle(rules)
        };
        let total_frames = if local.windows_monitor.is_some() {
            readout.frames
        } else {
            local
                .viewport_provider
                .as_ref()
                .map_or(0, |p| p.through_id)
                .max(local.session.packets.len() as u64)
        };
        let ready = !capturing || local.capture_session_started;
        cache.sampled = Some(Instant::now());
        cache.last = TrayTelemetry {
            capturing,
            can_capture,
            can_cycle,
            starting,
            stopping,
            remote_connected,
            generation,
            total_frames,
            can_review: ready && local.timeline_duration() > 0.0,
            can_mark: ready && local.can_add_bookmark(),
            interface: interface.clone(),
            readout: std::sync::Arc::new(readout),
        };
        cache.last.clone()
    }

    pub(super) fn handle_monitor_command(
        &mut self,
        ctx: &egui::Context,
        generation: u64,
        command: Command,
    ) {
        let local = &mut self.local;
        // A late click must never mark, pin, clear, or filter a replacement session.
        if generation != local.session_generation {
            return;
        }
        if command.opens_workbench() {
            local.remote.open = false;
            crate::platform_window::bring_workbench_to_front(ctx);
        }
        match command {
            Command::Copy(text) => ctx.copy_text(text),
            Command::LastMinute => {
                let end = local.timeline_duration();
                if end <= 0.0 {
                    return;
                }
                if let Some(provider) = local.viewport_provider.as_mut() {
                    provider.clear_step();
                }
                local.follow_live = false;
                local.view = ((end - 60.0).max(0.0), end);
                local.selection = None;
                local.playhead = end;
                local.investigation.comparing = false;
                local.playing = false;
                local.replay_active = false;
                local.replay_cursor = None;
                local.live_frame = None;
                local.rebuild_filter();
            }
            Command::Mark => {
                if local.capture_busy() && local.capture_session_started && local.can_add_bookmark()
                {
                    let previous = local.markers_ns.len();
                    local.add_bookmark_at_time(ctx, local.timeline_duration());
                    if local.markers_ns.len() != previous {
                        if let Some(monitor) = &local.windows_monitor {
                            monitor.lock().mark();
                        }
                    }
                }
            }
            Command::CycleInterface => {
                let interfaces = &local.capture.interfaces;
                if !local.capture_busy() && !interfaces.is_empty() {
                    let next = interfaces
                        .iter()
                        .position(|name| name == &local.capture.interface)
                        .map_or(0, |i| (i + 1) % interfaces.len());
                    local.capture.interface = interfaces[next].clone();
                }
            }
            Command::ResetPeak => {
                if let Some(monitor) = &local.windows_monitor {
                    monitor.lock().reset_peak();
                }
            }
            Command::ClearAlerts => {
                if let Some(monitor) = &local.windows_monitor {
                    monitor.lock().clear_alerts();
                }
            }
            Command::Topology => local.switch_analysis(ctx, inspector_ui::AnalysisMode::Topology),
            Command::Diagnostics => {
                local.switch_analysis(ctx, inspector_ui::AnalysisMode::Diagnostics)
            }
            Command::Unpin(id) => {
                if local.apply_unpinned_watch_ids(&[id]) {
                    local.sync_workbench_preferences(ctx);
                }
            }
            Command::FocusWatch(id) => {
                let Some(watch) = local
                    .compiled_status_watches()
                    .into_iter()
                    .find(|w| w.id == id)
                else {
                    return;
                };
                let Ok(filter) = source::packet_filter::codec::decode(&watch.rule_json) else {
                    return;
                };
                if let Some(id) = local
                    .custom_tracks
                    .iter()
                    .find(|t| t.filter == filter)
                    .map(|t| t.id)
                {
                    local.set_custom_track_visible(id, true);
                    local.reveal_custom_track = Some(id);
                    local.timeline_tracks_expanded = true;
                }
                local.packet_quick_search.clear();
                local.set_scope(TrackScope::Overall);
                local.apply_packet_filters(filter);
                local.switch_to_packets(ctx);
                workbench_integration::sync_packet_filter(ctx, generation, &local.packet_filters);
                workbench_integration::invalidate(ctx, generation);
            }
            Command::PinApp(name) => {
                let color = crate::live_telemetry::next_watch_color_idx(
                    local.compiled_status_watches().iter().map(|w| w.color_idx),
                );
                local.pin_from_monitor(ctx, crate::live_telemetry::app_watch(&name, color));
            }
            Command::PinPeer { label, display } => {
                let color = crate::live_telemetry::next_watch_color_idx(
                    local.compiled_status_watches().iter().map(|w| w.color_idx),
                );
                local.pin_from_monitor(
                    ctx,
                    crate::live_telemetry::peer_watch(&label, &display, color),
                );
            }
        }
        self.windows_tray_cache.sampled = None;
        ctx.request_repaint();
    }
}

impl Analyzer {
    fn pin_from_monitor(
        &mut self,
        ctx: &egui::Context,
        rule: Option<crate::live_telemetry::WatchRule>,
    ) {
        if self.compiled_status_watches().len() >= crate::live_telemetry::MAX_STATUS_WATCHES {
            return;
        }
        if let Some(rule) = rule {
            if self.apply_menu_pinned_rules(&[rule]) {
                self.sync_workbench_preferences(ctx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray_windows::Monitor;
    use protocol_analyzer_core::{Observation, ObservedFrame, PacketDirection, SourceMetadata};

    #[test]
    fn worker_and_quick_actions_stay_bound_to_the_local_recording() {
        let ctx = egui::Context::default();
        let mut app = SharedAnalyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        // Exercise in-memory preferences only.
        ctx.data_mut(|data| {
            data.remove::<WorkbenchPreferenceState>(egui::Id::new("workbench-preferences"))
        });
        app.local.custom_tracks.clear();
        app.local.windows_monitor = Some(Monitor::start(vec![]));
        let raw = source::sample().raw(0).unwrap();
        let frames = [0, 40, 125]
            .into_iter()
            .map(|s| ObservedFrame {
                observation: Observation {
                    timestamp_ticks: Some(1_700_000_000 + s),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw.clone(),
                },
                direction: Some(PacketDirection::Inbound),
                attribution: None,
            })
            .collect();
        let metadata = SourceMetadata {
            backend: "synthetic".into(),
            interface: Some("test".into()),
            clock: None,
        };
        app.local
            .append_capture_batch(metadata, CaptureBatch::Evidenced(frames));
        let until = Instant::now() + Duration::from_secs(5);
        while app.local.prepare_outstanding > 0 {
            app.local.drain_preparations();
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        let telemetry = app.build_windows_tray_telemetry(&ctx, true);
        assert_eq!(telemetry.total_frames, 3);
        assert_eq!(telemetry.readout.down, 3 * raw.len() as u64);
        assert!(telemetry.can_review && telemetry.can_mark);
        let generation = telemetry.generation;
        app.local.prepare_outstanding = 1;
        app.handle_monitor_command(&ctx, generation, Command::Mark);
        app.handle_monitor_command(&ctx, generation, Command::Mark);
        app.local.prepare_outstanding = 0;
        assert_eq!(app.local.markers_ns, [1_700_000_125_000_000_000]);
        app.local.remote.open = true;
        app.handle_monitor_command(&ctx, generation, Command::LastMinute);
        assert!(!app.local.remote.open);
        assert_eq!(app.local.view, (65., 125.));
        assert!(!app.local.follow_live);
        assert!(app.local.selection.is_none());
        app.handle_monitor_command(&ctx, generation, Command::Diagnostics);
        assert!(matches!(app.local.main_view, MainView::Diagnostics));
        app.handle_monitor_command(&ctx, generation, Command::Topology);
        assert!(matches!(app.local.main_view, MainView::Topology));
        app.handle_monitor_command(
            &ctx,
            generation,
            Command::PinPeer {
                label: "192.0.2.11:443".into(),
                display: "site.test".into(),
            },
        );
        let rules = app.local.compiled_status_watches();
        assert_eq!(rules.len(), 1);
        let id = rules[0].id.clone();
        app.handle_monitor_command(&ctx, generation, Command::FocusWatch(id.clone()));
        assert!(!app.local.packet_filters.is_empty());
        assert!(matches!(app.local.main_view, MainView::Packets));
        app.handle_monitor_command(&ctx, generation, Command::Unpin(id));
        assert!(app.local.compiled_status_watches().is_empty());
        use protocol_analyzer_core::{Knowledge, StopReason};
        app.local
            .finish_capture(StopReason::UserStopped, Knowledge::Known(7), 2, None);
        let stopped = app.build_windows_tray_telemetry(&ctx, false);
        assert!(stopped.readout.history.iter().any(|b| b.marked));
        assert_eq!(stopped.readout.dropped, 9);
        app.handle_monitor_command(&ctx, generation, Command::ClearAlerts);
        assert_eq!(
            app.build_windows_tray_telemetry(&ctx, false)
                .readout
                .dropped,
            0
        );
        assert_eq!(
            app.local.session.capture_quality().dropped,
            Knowledge::Known(7)
        );
        app.local.load(source::sample(), "different source".into());
        app.handle_monitor_command(&ctx, generation, Command::PinApp("stale".into()));
        assert!(app.local.compiled_status_watches().is_empty());
        assert!(app
            .build_windows_tray_telemetry(&ctx, false)
            .readout
            .history
            .is_empty());
    }

    #[test]
    fn panel_navigation_restores_workbench_but_copy_and_mark_do_not() {
        use crate::tray_windows::{TrayAction, TrayLifecycle};
        let mut life = TrayLifecycle {
            hidden_to_tray: true,
            ..Default::default()
        };
        for cmd in [
            Command::Copy("preview".into()),
            Command::Mark,
            Command::ClearAlerts,
            Command::ResetPeak,
        ] {
            life.on_action(TrayAction::Monitor(0, cmd));
            assert!(life.hidden_to_tray);
        }
        for cmd in [
            Command::Topology,
            Command::Diagnostics,
            Command::LastMinute,
            Command::FocusWatch("id".into()),
        ] {
            life.hidden_to_tray = true;
            life.on_action(TrayAction::Monitor(0, cmd));
            assert!(!life.hidden_to_tray);
        }
    }
}
