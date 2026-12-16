use super::*;

#[path = "ui/chrome_tests.rs"]
mod chrome_tests;

fn test_packet_page(ctx: &egui::Context, app: &mut Analyzer) {
    ctx.style_mut(|style| style.animation_time = 0.0);
    app.switch_to_packets(ctx);
}

fn visible_text(output: &egui::FullOutput, matches: impl Fn(&str) -> bool) -> Option<Rect> {
    output.shapes.iter().find_map(|shape| {
        let egui::Shape::Text(text) = &shape.shape else {
            return None;
        };
        let bounds = text.visual_bounding_rect();
        (matches(text.galley.text()) && shape.clip_rect.expand(1.0).contains_rect(bounds))
            .then_some(bounds)
    })
}

fn test_expand_process_names(ctx: &egui::Context, app: &Analyzer) {
    for key in app
        .session
        .application_catalog_keys(app.session.active_section)
        .flatten()
    {
        if let Some(name) = &key.name {
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new(("recorded-name-expanded", app.session_generation, name)),
                    true,
                )
            });
        }
    }
}

fn visible_pid_lane(output: &egui::FullOutput, minimum_width: f32) -> Rect {
    let pid_rows: Vec<_> = output
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text().starts_with("PID ") && shape.clip_rect.contains(text.pos) =>
            {
                Some(text.pos)
            }
            _ => None,
        })
        .collect();
    output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1
                    && rect.rect.width() > minimum_width
                    && pid_rows.iter().any(|point| rect.rect.contains(*point)) =>
            {
                let visible = rect.rect.intersect(shape.clip_rect);
                (visible.height() > 20.0).then_some(visible)
            }
            _ => None,
        })
        .expect("visible expanded PID lane")
}

fn test_text_filter(app: &mut Analyzer, text: &str) {
    let mut conditions = app
        .packet_filters
        .conditions()
        .iter()
        .filter(|c| !matches!(c.predicate, FilterPredicate::TextContains(_)))
        .cloned()
        .collect::<Vec<_>>();
    if !text.trim().is_empty() {
        conditions.push(FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains(text.into()),
        });
    }
    app.packet_filters = PacketFilterSet::new(FilterMode::All, conditions).unwrap();
}

fn test_protocol_filter(app: &mut Analyzer, predicate: FilterPredicate) {
    let mut conditions = app
        .packet_filters
        .conditions()
        .iter()
        .filter(|c| {
            !matches!(
                c.predicate,
                FilterPredicate::Protocol(_) | FilterPredicate::Icmpv4(_)
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    conditions.push(FilterCondition {
        relation: FilterRelation::Is,
        predicate,
    });
    app.packet_filters = PacketFilterSet::new(FilterMode::All, conditions).unwrap();
}

fn add_address_test_track(
    app: &mut Analyzer,
    name: &str,
    matcher: &str,
    direction: source::AddressDirection,
) -> u64 {
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction,
            matcher: matcher.parse().unwrap(),
        },
    }]])
    .unwrap();
    let id = app.add_custom_track(name.into(), filter);
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1)));
    id
}

fn settle_test_query(app: &mut Analyzer) {
    let ctx = egui::Context::default();
    for _ in 0..30 {
        if !app.packet_query_pending() {
            return;
        }
        app.advance_custom_tracks(&ctx);
        app.advance_frame_query();
    }
    panic!("small fixture filter did not settle");
}

#[test]
fn idle_track_visibility_preserves_selected_pinned_unknown_and_toggle_states() {
    assert!(!show_track_for_view(false, false, false, Some(0)));
    assert!(show_track_for_view(true, false, false, Some(0)));
    assert!(show_track_for_view(false, true, false, Some(0)));
    assert!(show_track_for_view(false, false, true, Some(0)));
    assert!(show_track_for_view(false, false, false, None));
    assert!(show_track_for_view(false, false, false, Some(1)));
}

#[test]
fn indexed_track_activity_uses_scope_and_half_open_viewport_bounds() {
    let mut session = source::sample();
    let overall = PageScope::Overall;
    let udp = PageScope::Protocol("UDP".into());
    assert_eq!(session.track_view_count(0, &overall, 0.0, 0.1), 1);
    assert_eq!(session.track_view_count(0, &overall, 0.1, 0.1), 0);
    assert_eq!(session.track_view_count(0, &udp, 0.0, 0.1), 1);
    assert_eq!(session.track_view_count(0, &udp, 0.1, 0.2), 1);

    let custom_id = 77;
    session.set_custom_track(custom_id, PacketFilterSet::default());
    assert!(session.prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1)));
    let custom = PageScope::Custom(custom_id);
    assert_eq!(session.track_view_count(0, &custom, 0.0, 0.1), 1);
    assert_eq!(session.track_view_count(0, &custom, 0.1, 0.2), 1);
}

#[test]
fn display_activity_range_includes_rightmost_packets_without_reaching_offscreen() {
    let session = source::sample();
    let coverage = session.time_bounds(0);
    let scope = PageScope::Overall;

    let one_frame = track_activity_range((0.0, 0.0), coverage).unwrap();
    assert_eq!(
        session.track_view_count(0, &scope, one_frame.0, one_frame.1),
        1
    );

    let exact_right = track_activity_range((0.0, 0.1), coverage).unwrap();
    assert_eq!(
        session.track_view_count(0, &scope, exact_right.0, exact_right.1),
        2
    );

    let latest = coverage.unwrap().1;
    let latest_frame = track_activity_range((latest, latest), coverage).unwrap();
    assert_eq!(
        session.track_view_count(0, &scope, latest_frame.0, latest_frame.1),
        1
    );

    assert!(track_activity_range((latest.next_up(), latest + 1.0), coverage).is_none());
}

#[test]
fn visible_idle_custom_track_keeps_its_ready_index_demanded() {
    let mut app = test_app();
    app.timeline_tracks_expanded = true;
    app.session = source::sample();
    app.view = (0.0, 1.0);
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction: source::AddressDirection::Either,
            matcher: "203.0.113.1".parse().unwrap(),
        },
    }]])
    .unwrap();
    let id = app.add_custom_track("空轨道".into(), filter);
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1)));
    assert!(app.session.custom_track_ready(id));
    assert_eq!(
        app.session
            .track_view_count(0, &PageScope::Custom(id), 0.0, 1.0),
        0
    );

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );

    assert!(app
        .indexed_lanes
        .iter()
        .any(|lane| lane.scope == PageScope::Custom(id)));
    assert!(app.session.custom_track_ready(id));
}

fn attributed_test_frame(
    observation: protocol_analyzer_core::Observation,
) -> protocol_analyzer_core::ObservedFrame {
    use protocol_analyzer_core::pktap::{ProcessAttribution, ProcessIdentity};
    protocol_analyzer_core::ObservedFrame {
        observation,
        attribution: Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(141),
                name: Some("test-process".into()),
            }),
            effective_process: None,
        }),
        direction: None,
    }
}

#[test]
fn workspace_header_switches_remote_without_resetting_local_state() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.view = (1.0, 5.0);
    app.selection = Some((2.0, 3.0));
    app.track_scope = TrackScope::App(None);
    app.drawer_open = true;
    app.show_settings = true;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.workspace_header(ctx, false);
            },
        )
    };
    let pointer = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    for (label, remote) in [("远端", true), ("本机", false)] {
        let output = render(&mut app, vec![]);
        let label_x = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == wanted => Some(text.pos.x),
                    _ => None,
                })
                .expect("visible navigation label")
        };
        assert!(label_x("本机") < label_x("远端") && label_x("远端") < label_x("设置"));
        let pos = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("header switch");
        render(
            &mut app,
            vec![egui::Event::PointerMoved(pos), pointer(pos, true)],
        );
        render(&mut app, vec![pointer(pos, false)]);
        assert_eq!(app.remote.open, remote);
        assert!(!app.drawer_open);
        assert!(!app.show_settings);
        let after = render(&mut app, vec![]);
        let has_text = |wanted: &str| {
            after.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == wanted))
        };
        assert!(has_text(if remote { "remote-host" } else {"测试数据"}));
        assert!(!has_text("文件"), "current document is the menu button");
        assert_eq!(app.view, (1.0, 5.0));
        assert_eq!(app.selection, Some((2.0, 3.0)));
        assert!(matches!(app.track_scope, TrackScope::App(None)));
    }
}

#[test]
fn separate_source_rules_survive_switches_and_preference_roundtrip() {
    let filter = |name: &str| {
        PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::TextContains(name.into()),
            }],
        )
        .unwrap()
    };
    let mut local = test_app();
    let mut remote = test_app();
    remote.remote.open = true;
    remote.workspace_remote = true;
    let mut local_prefs = workbench_preferences::WorkbenchPreferences::default();
    let mut remote_prefs = workbench_preferences::WorkbenchPreferences::default();
    local.add_custom_track("本机已有".into(), filter("local"));
    local.merge_portable_preferences(&mut local_prefs);
    let local_before = workbench_preferences::encode(&local_prefs).unwrap();
    remote.merge_portable_preferences(&mut remote_prefs);
    assert_eq!(
        workbench_preferences::encode(&local_prefs).unwrap(),
        local_before
    );
    remote.add_custom_track("远端新增".into(), filter("remote"));
    remote.merge_portable_preferences(&mut remote_prefs);
    local.add_custom_track("本机新增".into(), filter("more"));
    local.merge_portable_preferences(&mut local_prefs);
    let local_reopened =
        workbench_preferences::decode(&workbench_preferences::encode(&local_prefs).unwrap())
            .unwrap();
    let remote_reopened =
        workbench_preferences::decode(&workbench_preferences::encode(&remote_prefs).unwrap())
            .unwrap();
    assert_eq!(
        local_reopened
            .rules
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        vec!["本机已有", "本机新增"]
    );
    assert_eq!(
        remote_reopened
            .rules
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        vec!["远端新增"]
    );
}

#[test]
fn remote_terminal_quality_and_stop_reason_survive_pcapng_export() {
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    let cases = [
        (
            "stopped",
            None,
            None,
            Knowledge::Unknown,
            StopReason::Completed,
            true,
        ),
        (
            "stopped",
            Some(0),
            Some("requested"),
            Knowledge::Known(0),
            StopReason::UserStopped,
            true,
        ),
        (
            "stopped",
            Some(7),
            Some("limit"),
            Knowledge::Known(7),
            StopReason::Completed,
            true,
        ),
        (
            "stopped",
            Some(0),
            Some("quota"),
            Knowledge::Known(0),
            StopReason::Completed,
            true,
        ),
        (
            "failed",
            Some(3),
            Some("requested"),
            Knowledge::Known(3),
            StopReason::Failed("远端会话状态：failed".into()),
            false,
        ),
        (
            "interrupted",
            None,
            None,
            Knowledge::Unknown,
            StopReason::Failed("远端会话状态：interrupted".into()),
            false,
        ),
    ];
    for (index, (state, kernel, reason, expected, stop, complete)) in cases.into_iter().enumerate()
    {
        let metadata = SourceMetadata {
            backend: "fixture remote".into(),
            interface: Some("lo".into()),
            clock: None,
        };
        let mut session = Session::new_live(metadata).unwrap();
        let data = source::sample().raw(0).unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(42),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32 + 1,
                data,
            }])
            .unwrap();
        let stats = crate::remote::RemoteCaptureStats {
            kernel_dropped: kernel,
            queue_dropped:kernel.map(|_|648),peak_queued_frames:None,
            truncated: Some(1),
            observed_uncommitted: Some(2),
            stop_reason: reason.map(str::to_owned),
        };
        let (actual_complete, status) = finish_remote_snapshot(
            &mut session,
            state,
            Some(&stats),
            0,
            &RemoteHydrationCache::default(),
        );
        assert_eq!(actual_complete, complete);
        assert_eq!(session.capture_quality().dropped, expected);
        assert_eq!(
            session.capture_quality().application_dropped,
            kernel.map_or(Knowledge::Unknown,|_|Knowledge::Known(648))
        );
        assert_eq!(session.capture_quality().filtered, Knowledge::Unknown);
        assert_eq!(session.capture_quality().truncated, 1);
        assert!(status.contains("已读取帧截断 1") && status.contains("已观测但未提交 2 帧"));
        if reason == Some("quota") {
            assert!(status.starts_with("远端存储空间已满，已自动停止录制"));
        }
        if kernel == Some(0) {
            assert!(status.contains("内核丢包 0"));
        }
        if kernel.is_none() {
            assert!(status.contains("内核丢包未知"));
        }
        let path = std::env::temp_dir().join(format!(
            "pa-remote-quality-{}-{index}.pcapng",
            std::process::id()
        ));
        session.save_new(&path).unwrap();
        let reopened = Capture::open(&path).unwrap();
        assert_eq!(reopened.quality.dropped, expected);
        assert_eq!(reopened.quality.application_dropped, kernel.map_or(Knowledge::Unknown,|_|Knowledge::Known(648)));
        assert_eq!(reopened.quality.filtered, Knowledge::Unknown);
        assert_eq!(
            format!("{:?}", reopened.stop_reason),
            format!("{:?}", Some(stop))
        );
        std::fs::remove_file(path).unwrap();
    }
    assert!(!remote_snapshot_ready(Some(false), 1, 1, false));
    assert!(!remote_snapshot_ready(None, 1, 1, false));
    assert!(!remote_snapshot_ready(Some(true), 2, 1, false));
    assert!(!remote_snapshot_ready(Some(true), 1, 1, true));
    assert!(remote_snapshot_ready(Some(true), 1, 1, false));
    let mut app = test_app();
    app.status = "远端连接中断；已完整读取的已停止会话仍可离线查看和保存".into();
    let mut needs_restore = true;
    restore_frozen_remote_status(
        &mut app,
        true,
        Some("远端会话已停止；内核丢包 0"),
        &mut needs_restore,
    );
    assert!(app.remote_complete && app.status.contains("内核丢包 0"));
    assert!(!needs_restore);
    for message in ["保存成功", "保存失败"] {
        app.status = message.into();
        // Saving may occur while disconnected, before the next reconnect.
        needs_restore = true;
        restore_frozen_remote_status(
            &mut app,
            true,
            Some("远端会话已停止；内核丢包 0"),
            &mut needs_restore,
        );
        assert_eq!(app.status, message);
    }
    needs_restore = true;
    app.status = "未选择有效远端会话；当前显示上一次读取的数据".into();
    restore_frozen_remote_status(
        &mut app,
        false,
        Some("远端会话异常结束"),
        &mut needs_restore,
    );
    assert!(!app.remote_complete && app.status.contains("异常结束"));
}

#[test]
fn remote_batch_frame_budget_limits_work_without_starving_first_batch() {
    use std::time::Duration;
    assert!(may_drain_remote_batch(0, Duration::from_millis(20)));
    assert!(may_drain_remote_batch(1, Duration::from_micros(9_999)));
    assert!(!may_drain_remote_batch(1, Duration::from_millis(10)));
    assert!(may_drain_remote_batch(3, Duration::ZERO));
    assert!(!may_drain_remote_batch(4, Duration::ZERO));
}

fn remote_feed_test_source() -> crate::remote::Remote {
    crate::remote::Remote::test_range_source(
        serde_json::json!({
            "session_id": "batch", "interface": "eth0", "packets": "5004", "state": "running"
        }),
        None,
    )
    .unwrap()
}

fn remote_test_batch(
    source: &crate::remote::feed::SourceId,
    id: u64,
) -> Box<crate::remote::feed::Batch> {
    Box::new(crate::remote::feed::Batch {
        source: source.clone(),
        start: id,
        end: id,
        snapshot: id,
        header_only: true,
        body_omitted: vec![true],
        prepared: source::PreparedLiveBatch::plain(
            source.metadata(),
            vec![capture_save_test_observation(id)],
        )
        .unwrap(),
    })
}

#[test]
fn remote_feed_commits_once_and_retries_from_tail_after_second_ack_fails() {
    use crate::remote::feed::Update;
    let control = remote_feed_test_source();
    let (source, count, _) = control.selected_source().unwrap();
    let mut app = test_app();
    app.load(Session::new_live(source.metadata()).unwrap(), String::new());
    assert_eq!(app.remote_feed_resume_after(&control, count), 4);
    let mut ready = ReadyRemoteBatches::new();
    let mut version = app.session.save_content_version();
    for (ids, expected_acks, fail_at) in [
        (5..=6, &[5, 6][..], None),
        (7..=9, &[7, 8], Some(8)),
        (10..=10, &[10], None),
    ] {
        let tail = *ids.end();
        let mut updates: ReadyRemoteBatches =
            ids.map(|id| remote_test_batch(&source, id)).collect();
        let mut acks = Vec::new();
        let result = app.drain_remote_feed(
            &mut ready,
            &source,
            count,
            || updates.pop_front().map(Update::Batch),
            |end| {
                acks.push(end);
                if Some(end) == fail_at {
                    Err("offline".into())
                } else {
                    Ok(())
                }
            },
        );
        if fail_at.is_some() {
            assert!(matches!(result, Err(RemoteFeedError::Retryable(_))));
        } else {
            assert!(result.is_ok());
        }
        assert_eq!(acks, expected_acks);
        assert_eq!(app.remote_feed_resume_after(&control, count), tail);
        version += 1;
        assert_eq!(app.session.save_content_version(), version);
    }
    assert_eq!(app.remote_hydration.body_omitted.len(), 6);
}

#[test]
fn remote_feed_stops_at_gap_or_source_change_and_never_acks_failed_commits() {
    let (source, count, _) = remote_feed_test_source().selected_source().unwrap();
    let batch = |id| remote_test_batch(&source, id);
    let reject = |app: &mut Analyzer, ready: &mut ReadyRemoteBatches| {
        let prefix = app.session.data_revision();
        let result =
            app.drain_remote_feed(ready, &source, count, || None, |_| panic!("unexpected ACK"));
        assert!(matches!(result, Err(RemoteFeedError::RequiresReload(_))));
        assert_eq!(app.session.data_revision(), prefix);
    };
    let mut changed = batch(2);
    changed.source.session = "other".into();
    for boundary in [batch(3), changed] {
        let mut app = test_app();
        app.load(Session::new_live(source.metadata()).unwrap(), String::new());
        let mut ready = ReadyRemoteBatches::from([batch(1), boundary]);
        let mut acks = Vec::new();
        let result = app.drain_remote_feed(
            &mut ready,
            &source,
            count,
            || None,
            |end| {
                acks.push(end);
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(acks, [1]);
        assert_eq!(ready.len(), 1);
        assert_eq!(app.remote_committed_end(), 1);
        reject(&mut app, &mut ready);
    }

    // A file session rejects the actual append even for a valid contiguous range.
    let mut app = test_app();
    let end = app.remote_committed_end();
    let mut ready = ReadyRemoteBatches::from([batch(end + 1), batch(end + 2)]);
    reject(&mut app, &mut ready);
    assert!(app.capture_ingest_failed);
    assert!(!app.remote_header_only && app.remote_hydration.body_omitted.is_empty());
}

#[test]
fn remote_appending_enables_active_streaming_coast_and_60hz_pacing() {
    use std::time::{Duration, Instant};

    let ctx = egui::Context::default();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "remote-live".into(),
        interface: Some("eth0".into()),
        clock: None,
    })
    .unwrap();
    let data = vec![0u8; 60];
    session
        .append_live(vec![protocol_analyzer_core::Observation {
            timestamp_ticks: Some(10_000_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }])
        .unwrap();
    app.load(session, "live".into());
    app.follow_latest();

    assert!(!app.is_actively_streaming());
    app.remote_appending = true;
    assert!(app.is_actively_streaming());

    // Simulate a live wall anchor 100ms in the past so publish_live_frame() must coast forward.
    let initial_horizon = app.live_frame.unwrap().horizon.unwrap();
    app.live_wall_anchor = Some((Instant::now() - Duration::from_millis(100), initial_horizon));
    let out = ctx.run(egui::RawInput::default(), |ctx| {
        app.update_capture(ctx);
    });
    let coasted_horizon = app.live_frame.unwrap().horizon.unwrap();
    assert!(
        coasted_horizon > initial_horizon,
        "expected remote live streaming to coast horizon forward: {initial_horizon} -> {coasted_horizon}"
    );
    let repaint_delay = out
        .viewport_output
        .values()
        .next()
        .expect("primary viewport output")
        .repaint_delay;
    assert!(
        repaint_delay <= Duration::from_millis(20),
        "expected 60 Hz (~16 ms) repaint pacing during remote live follow, got {repaint_delay:?}"
    );
}

#[test]
fn topology_sparkline_drag_and_click_share_the_l1_time_selection() {
    use egui::{Event, Modifiers, PointerButton};

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.main_view = MainView::Topology;
    app.selection = None;
    app.follow_live = true;
    app.rebuild_filter();

    let render = |app: &mut Analyzer, time, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 720.0))),
                time: Some(time),
                events,
                ..Default::default()
            },
            |ctx| {
                app.show_workbench_timeline(ctx);
                egui::CentralPanel::default().show(ctx, |ui| app.show_main_workspace(ui, false));
            },
        )
    };
    let initial = render(&mut app, 0.1, vec![]);
    let (first, last) = app.view;
    let spark = initial
        .shapes
        .iter()
        .rev()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
            _ => None,
        })
        .expect("topology sparkline background");
    let point = |fraction| Pos2::new(spark.left() + spark.width() * fraction, spark.center().y);
    let (start, end) = (point(0.25), point(0.75));
    let button = |pos, pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    render(
        &mut app,
        0.2,
        vec![Event::PointerMoved(start), button(start, true)],
    );
    render(&mut app, 0.3, vec![Event::PointerMoved(end)]);
    let selection = app.selection.expect("drag updates the shared time range");
    assert!((selection.0 - (first + (last - first) * 0.25)).abs() < 1e-5);
    assert!((selection.1 - (first + (last - first) * 0.75)).abs() < 1e-5);
    assert!(!app.follow_live);
    assert_eq!(app.workbench_time_range(), selection);
    assert_eq!(app.current_topology(&ctx).selection, Some(selection));
    render(&mut app, 0.4, vec![button(end, false)]);

    let has_band = |output: &egui::FullOutput, alpha| {
        output.shapes.iter().any(|shape| {
            matches!(&shape.shape,
                egui::Shape::Rect(rect) if rect.fill == theme::with_alpha(TIME_SELECTION, alpha)
            )
        })
    };
    let selected = render(&mut app, 0.5, vec![]);
    assert!(
        has_band(&selected, 56),
        "topology draws the shared selection"
    );
    assert!(has_band(&selected, 72), "L1 draws the shared selection");

    app.focused_selection = Some(selection);
    render(&mut app, 0.6, vec![button(end, true)]);
    render(&mut app, 0.7, vec![button(end, false)]);
    assert_eq!(app.selection, None);
    assert_eq!(app.focused_selection, None);
    assert_eq!(app.current_topology(&ctx).selection, None);
    let cleared = render(&mut app, 0.8, vec![]);
    assert!(!has_band(&cleared, 56) && !has_band(&cleared, 72));
}

#[test]
fn remote_live_tail_resumes_and_hydrates_by_server_id_without_coasting_during_catch_up() {
    use crate::remote::feed::Batch;
    use protocol_analyzer_core::Observation;
    use std::time::Duration;

    let ctx = egui::Context::default();
    let control = crate::remote::Remote::test_range_source(
        serde_json::json!({
            "session_id": "live-tail", "interface": "eth0",
            "packets": "200000", "state": "running"
        }),
        None,
    )
    .unwrap();
    let (identity, count, _) = control.selected_source().unwrap();
    assert_eq!(control.live_tail_frames(), 5_000);

    let mut app = test_app();
    app.workspace_remote = true;
    app.load_source(
        Session::new_live(identity.metadata()).unwrap(),
        String::new(),
        ViewedSource::Remote("live-tail".into()),
    );
    app.remote_appending = true;
    app.follow_latest();
    assert_eq!(app.remote_feed_resume_after(&control, count), 195_000);
    assert_eq!(app.remote_base_offset, 195_000);
    assert_eq!(app.remote_feed_resume_after(&control, count + 100), 195_000);

    let batch = |start, end| Batch {
        source: identity.clone(),
        start,
        end,
        snapshot: count,
        header_only: true,
        body_omitted: vec![true; (end - start + 1) as usize],
        prepared: source::PreparedLiveBatch::plain(
            identity.metadata(),
            (start..=end)
                .map(|id| Observation {
                    timestamp_ticks: Some(id),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: 200,
                    data: vec![0; 160],
                })
                .collect(),
        )
        .unwrap(),
    };
    assert!(app
        .commit_remote_batch(batch(1, 1), &identity, count)
        .is_err());
    app.commit_remote_batch(batch(195_001, 195_001), &identity, count)
        .unwrap();
    assert_eq!(app.remote_feed_resume_after(&control, count + 100), 195_001);
    assert_eq!(
        app.status,
        "远端实时窗口：已载入最新 1 帧（会话累计 200,000 帧）"
    );
    assert!(app.remote_catching_up);

    app.selected = Some(0);
    assert!(app.needs_remote_full_packet(0));
    let packet_id = app.remote_packet_id(0);
    assert_eq!(packet_id, 195_001);
    app.remote_hydration.inflight = Some(0);
    app.apply_remote_full_packet(packet_id - 1, Ok(vec![1; 200]), &ctx);
    assert_eq!(app.remote_hydration.inflight, Some(0));
    assert!(app.remote_hydration.full_packets.is_empty());
    let full = vec![2; 200];
    app.apply_remote_full_packet(packet_id, Ok(full.clone()), &ctx);
    assert_eq!(app.remote_hydration.full_packets.get(&0), Some(&full));
    assert_eq!(app.remote_hydration.inflight, None);

    let tip = app.captured_latest_endpoint().unwrap();
    app.live_wall_anchor = Some((Instant::now() - Duration::from_millis(100), tip));
    app.publish_live_frame();
    assert_eq!(app.live_frame.unwrap().horizon, Some(tip));
    assert_eq!(app.live_wall_anchor, None);

    app.commit_remote_batch(batch(195_002, 199_743), &identity, count)
        .unwrap();
    assert!(app.remote_catching_up);
    app.commit_remote_batch(batch(199_744, 199_744), &identity, count)
        .unwrap();
    assert!(!app.remote_catching_up);
    let tip = app.captured_latest_endpoint().unwrap();
    app.publish_live_frame();
    assert_eq!(app.live_frame.unwrap().horizon, Some(tip));
    assert_eq!(app.live_wall_anchor.unwrap().1, tip);
    app.live_wall_anchor = Some((Instant::now() - Duration::from_millis(100), tip));
    app.publish_live_frame();
    assert!(app.live_frame.unwrap().horizon.unwrap() > tip);

    app.commit_remote_batch(batch(199_745, count), &identity, count)
        .unwrap();
    assert!(remote_snapshot_ready(
        Some(true),
        count,
        app.remote_committed_end(),
        false
    ));
    let (complete, status) = finish_remote_snapshot(
        &mut app.session,
        "stopped",
        None,
        app.remote_base_offset,
        &app.remote_hydration,
    );
    assert!(!complete);
    assert!(status.starts_with("远端会话已停止，已载入最新 5,000 帧（会话累计 200,000 帧）"));
    app.remote_catching_up = true;
    app.load(source::sample(), String::new());
    assert_eq!(app.remote_base_offset, 0);
    assert!(!app.remote_catching_up);
}

#[test]
fn remote_header_only_frames_preserve_real_truncation_warnings() {
    use crate::remote::feed::Batch;
    use protocol_analyzer_core::Observation;

    let control = crate::remote::Remote::test_range_source(
        serde_json::json!({"session_id":"header-only", "interface":"eth0", "packets":"2", "state":"running"}),
        None,
    )
    .unwrap();
    let (identity, count, _) = control.selected_source().unwrap();
    let mut app = test_app();
    app.load_source(
        Session::new_live(identity.metadata()).unwrap(),
        String::new(),
        ViewedSource::Remote("header-only".into()),
    );
    let full = synth_eth_ipv4_udp(50500, 88, &[0; 1458]);
    let frame = |ticks| Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: 1500,
        data: full[..160].to_vec(),
    };
    let batch = Batch {
        source: identity.clone(),
        start: 1,
        end: 2,
        snapshot: count,
        header_only: true,
        body_omitted: vec![true, false],
        prepared: source::PreparedLiveBatch::plain(identity.metadata(), vec![frame(0), frame(1)])
            .unwrap(),
    };
    app.commit_remote_batch(batch, &identity, count).unwrap();
    assert_eq!(app.session.captured_len(0), Some(160));
    assert_eq!(app.session.capture_quality().truncated, 2);
    assert_eq!(
        app.remote_hydration.capture_truncated_count(&app.session),
        1
    );
    app.view = (0.0, 1.0);
    app.rebuild_filter();

    for hydrated in [false, true] {
        if hydrated {
            app.remote_hydration.insert(0, full.clone());
            app.topology_cache = None;
        }
        let ctx = egui::Context::default();
        let graph = app.current_topology(&ctx);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!((graph.edges[0].frames, graph.edges[0].warnings), (2, 1));
        let page = inspector_ui::completed_analysis(&app, &ctx, inspector_ui::AnalysisMode::Diagnostics);
        assert_eq!(page.examined, 2);
        assert_eq!(
            page.rows
                .iter()
                .filter(|row| row.primary == "捕获截断")
                .count(),
            1
        );
    }
}

#[test]
fn remote_appending_disables_replay_without_changing_local_capture_state() {
    let mut app = test_app();
    assert!(!app.capture_busy());
    app.remote_appending = true;
    assert!(app.view_is_appending());
    assert!(!app.can_replay());
    assert!(!app.capture_busy());
    app.remote_appending = false;
    assert!(!app.view_is_appending());
}

#[test]
fn compact_protocol_legend_stays_inside_pane_and_track_matches_main_chart() {
    let ctx = egui::Context::default();
    ctx.set_pixels_per_point(1.3);
    theme::install_numeric_font(&ctx);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let original = source::open(&fixture).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "legend fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let make = |bytes: Vec<u8>, tick| {
        attributed_test_frame(protocol_analyzer_core::Observation {
            timestamp_ticks: Some(tick),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes,
        })
    };
    let mut frames: Vec<_> = (0..original.packets.len())
        .map(|i| make(original.raw(i).unwrap(), i as u64))
        .collect();
    let mut ipv6 = vec![0u8; 14 + 40 + 8];
    ipv6[12..14].copy_from_slice(&[0x86, 0xdd]);
    ipv6[14] = 0x60;
    ipv6[18..20].copy_from_slice(&8u16.to_be_bytes());
    ipv6[20] = 58;
    ipv6[21] = 64;
    ipv6[54] = 128;
    frames.push(make(ipv6, 7));
    session.append_live_evidenced(frames).unwrap();
    let mut app = test_app();
    app.load(session, "legend fixture".into());
    let counts = app
        .session
        .protocol_counts(app.session.active_section)
        .unwrap()
        .clone();
    for name in ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"] {
        assert!(
            counts.get(name).copied().unwrap_or(0) > 0,
            "fixture missing {name}"
        );
    }
    let mut pane_right = 0.0;
    let mut render = || {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 560.0))),
                ..Default::default()
            },
            |ctx| {
                let pane = egui::Frame::new().inner_margin(egui::Margin::same(12));
                egui::CentralPanel::default().frame(pane).show(ctx, |ui| {
                    pane_right = ui.max_rect().right();
                    app.timeline_toolbar(ui);
                    app.timeline(ui, false);
                    app.timeline_tracks(ui);
                });
            },
        )
    };
    let _ = render();
    let output = render();
    for name in ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"] {
        if counts.get(name).copied().unwrap_or(0) == 0 {
            continue;
        }
        let wanted = name;
        let (bounds, clip) = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => Some((
                    text.galley.rect.translate(text.pos.to_vec2()),
                    shape.clip_rect,
                )),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing legend {name}"));
        assert!(output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Circle(c) => c.fill==protocol_color(name)
                && (c.center.y-bounds.center().y).abs()<1.1
                && (c.center.x+9.0-bounds.left()).abs()<1.1
                && shape.clip_rect.contains(c.center),
            _=>false,
        }), "missing or misplaced dot for {name}");
        assert!(
            clip.expand(0.6).contains_rect(bounds) && bounds.right() <= pane_right + 0.6,
            "clipped legend {name}: {bounds:?}, {clip:?}"
        );
    }
    let main = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if rect.fill == TIMELINE_BG && (rect.rect.height() - 62.0 + 20.0).abs() < 1.0 =>
            {
                Some(rect.rect)
            }
            _ => None,
        })
        .expect("main chart");
    let row = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if rect.fill == TIMELINE_BG
                    && (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1
                    && rect.rect.width() > main.width() =>
            {
                Some(rect.rect)
            }
            _ => None,
        })
        .expect("application row");
    let chart_left = row.left() + timeline_ui::track_gutter(row.width());
    assert!(
        (chart_left - main.left()).abs() < 0.6,
        "track {row:?}, main {main:?}"
    );
    assert!((row.right() - main.right()).abs() < 0.6 && row.right() <= pane_right + 0.6);
}

#[test]
fn compact_name_rows_expand_and_filter_without_spending_header_rows() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let bytes = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "compact fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frames = (0..5)
        .flat_map(|name| (0..2).map(move |pid| (name, pid)))
        .map(|(name, pid)| {
            let mut frame = attributed_test_frame(Observation {
                timestamp_ticks: Some((name * 2 + pid) as u64),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            });
            let process = frame
                .attribution
                .as_mut()
                .unwrap()
                .process
                .as_mut()
                .unwrap();
            process.name = Some(format!("app-{name}"));
            process.pid = Some(100 + name * 2 + pid);
            frame
        })
        .collect();
    session.append_live_evidenced(frames).unwrap();
    let ctx = egui::Context::default();
    ctx.set_pixels_per_point(1.3);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.load(session, "compact fixture".into());
    app.selection = Some((1.0, 4.0));
    let view = app.view;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_max_width(470.0);
                    ui.set_max_height(280.0);
                    app.timeline_tracks(ui);
                });
            },
        )
    };
    let text_pos = |output: &egui::FullOutput, label: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.text() == label && shape.clip_rect.contains(text.pos) =>
                {
                    Some(text.pos)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible {label}"))
    };
    let first = render(&mut app, vec![]);
    let top = text_pos(&first, "app-0");
    let fourth = text_pos(&first, "app-3");
    assert!(
        (3.0 * TRACK_ROW_HEIGHT..=3.0 * (TRACK_ROW_HEIGHT + 4.0)).contains(&(fourth.y - top.y)),
        "top {top:?} fourth {fourth:?}"
    );
    let button = egui::pos2(top.x - 15.0, top.y + 5.0);
    let pointer = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(
        &mut app,
        vec![egui::Event::PointerMoved(button), pointer(button, true)],
    );
    let expanded = render(&mut app, vec![pointer(button, false)]);
    let expanded = if expanded
        .shapes
        .iter()
        .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "PID 100"))
    {
        expanded
    } else {
        render(&mut app, vec![])
    };
    text_pos(&expanded, "PID 100");
    assert!(matches!(app.track_scope, TrackScope::Overall));
    let label = text_pos(&expanded, "app-0") + egui::vec2(8.0, 5.0);
    render(
        &mut app,
        vec![egui::Event::PointerMoved(label), pointer(label, true)],
    );
    render(&mut app, vec![pointer(label, false)]);
    assert!(matches!(&app.track_scope, TrackScope::RecordedName(_, name) if name == "app-0"));
    assert_eq!(app.selection, None); // Existing scope changes clear the old scope's selection.
    assert_eq!(app.view, view);
}

#[test]
fn right_filter_keeps_live_tracks_and_history_view_independent() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    for (width, height, scale) in [(780.0, 560.0, 1.3), (1280.0, 800.0, 1.0)] {
        let bytes = source::sample().raw(0).unwrap();
        let packet = |tick| {
            attributed_test_frame(Observation {
                timestamp_ticks: Some(tick),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            })
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "filter fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live_evidenced((0..=10).map(packet).collect())
            .unwrap();
        let ctx = egui::Context::default();
        ctx.set_pixels_per_point(scale);
        theme::install_numeric_font(&ctx);
        let mut app = test_app();
        app.initial_placement_pending = false;
        app.load(session, "filter fixture".into());
        app.begin_live_follow(8.0, 16.0);
        let mut frame = eframe::Frame::_new_kittest();
        let mut render = |app: &mut Analyzer| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                    ..Default::default()
                },
                |ctx| eframe::App::update(app, ctx, &mut frame),
            )
        };
        render(&mut app);
        app.main_view = MainView::Topology;
        let before = app.view;
        let empty = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        app.apply_packet_filters(empty);
        let output = render(&mut app);
        assert_eq!(app.filtered_len(), 0);
        assert_eq!(app.view, before);
        assert!(app.follow_live);
        assert!(app.track_scope == TrackScope::Overall);
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "test-process")));
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "筛选匹配")));
        app.session.append_live_evidenced(vec![packet(11)]).unwrap();
        app.publish_live_frame();
        app.rebuild_filter();
        let after_append = render(&mut app);
        assert!(app.view.1 > before.1);
        assert!(after_append
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "test-process")));
        app.follow_live = false;
        let history = navigation::end_at_most(app.view, app.navigation_end());
        app.view = history;
        app.apply_packet_filters(PacketFilterSet::default());
        render(&mut app);
        assert_eq!(app.view, history);
        assert!(!app.follow_live);
    }
}

#[test]
fn indexed_lane_invalidates_when_section_changes_with_same_session_revision() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    let mut session = source::open(&path).unwrap();
    assert_eq!(session.sections.len(), 2);
    let sections = session.sections.clone();
    let mut lanes = Vec::new();
    let scope = source::session_worker::PageScope::Overall;
    let first = indexed_lane(&mut lanes, &session, scope.clone(), (0.0, 10.0), 16).section;
    session.select_section(sections[1]);
    let second = indexed_lane(&mut lanes, &session, scope, (0.0, 10.0), 16).section;
    assert_eq!(first, sections[0]);
    assert_eq!(second, sections[1]);
}

#[test]
fn large_selection_uses_indexed_pages_with_exact_half_open_bounds() {
    let mut app = test_app();
    let bytes = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let observations = (0..1200u64)
        .map(|i| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(i * 1000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        })
        .map(attributed_test_frame)
        .collect();
    session.append_live_evidenced(observations).unwrap();
    app.load(session, String::new());
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    test_expand_process_names(&ctx, &app);
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.timeline_tracks(ui));
    });
    assert!(
        app.track_cache.is_none(),
        "production rendering must not build the legacy packet vectors"
    );
    let lane = app
        .indexed_lanes
        .iter()
        .find(|lane| {
            lane.scope
                == source::session_worker::PageScope::Application(packet_app_key(&app.session, 0))
        })
        .unwrap();
    assert_eq!(lane.view.total, 1200);
    assert!(
        lane.view.points.is_none(),
        "dense lane must not copy per-packet points"
    );
    app.selection = Some((0.1, 1.1));
    app.rebuild_filter();
    assert!(app.indexed_filter.is_some());
    assert!(app.filtered.is_empty());
    assert_eq!(app.filtered_len(), 1000);
    assert_eq!(app.filtered_page(497, 4), vec![597, 598, 599, 600]);
    assert!(app.filtered_contains(100));
    assert!(!app.filtered_contains(1100));
    let text = app.session.packets[100].protocol.to_lowercase();
    test_text_filter(&mut app, &text);
    app.rebuild_filter();
    assert!(app.indexed_filter.is_some());
    assert_eq!(app.filtered_len(), 1000);
    assert_eq!(app.filtered_page(497, 4), vec![597, 598, 599, 600]);
    test_text_filter(&mut app, "");
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    app.rebuild_filter();
    assert!(app.indexed_filter.is_some());
    assert!(app.filtered.is_empty());
    assert_eq!(app.filtered_len(), 1000);
    assert_eq!(app.filtered_page(497, 4), vec![597, 598, 599, 600]);
}

#[test]
fn paced_repaint_respects_requested_interval_after_egui_prediction() {
    let ctx = egui::Context::default();
    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }
    let fast = ctx.run(Default::default(), |ctx| request_paced_repaint(ctx, 16));
    assert_eq!(
        fast.viewport_output[&egui::ViewportId::ROOT].repaint_delay,
        std::time::Duration::ZERO,
        "60Hz animation cadence should align to next VSync without dropping to 30 FPS"
    );
    // egui carries an immediate repaint into the next pass. Consume it
    // before measuring the separate 100 ms timer on an idle viewport.
    let _ = ctx.run(Default::default(), |_| {});
    let slow = ctx.run(Default::default(), |ctx| request_paced_repaint(ctx, 100));
    let delay = slow.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
    assert!(
        delay >= std::time::Duration::from_millis(50)
            && delay <= std::time::Duration::from_millis(105),
        "unexpected slow timer repaint delay: {delay:?}"
    );
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{nonce}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn capture_save_test_observation(ticks: u64) -> protocol_analyzer_core::Observation {
    let data = synth_eth_ipv4_udp(50500, 88, b"capture save");
    protocol_analyzer_core::Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data,
    }
}

fn capture_save_test_app() -> Analyzer {
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic resident capture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live((0..3).map(capture_save_test_observation).collect())
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.unsaved = true;
    app.initial_placement_pending = false;
    app
}

fn wait_for_capture_save(app: &mut Analyzer, ctx: &egui::Context) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while app.capture_save.is_some() {
        app.poll_capture_save(ctx);
        assert!(
            Instant::now() < deadline,
            "background capture save timed out"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
#[cfg(unix)]
fn sealed_capture_counters_persist_with_their_original_provenance() {
    use protocol_analyzer_core::{Knowledge, StopReason};
    let dir = TempDir::new("pa-reopen-statistics");
    let ctx = timeline_test_context();
    for dropped in [0, 17] {
        let mut app = capture_save_test_app();
        app.viewed_source = ViewedSource::Capture("lo0".into());
        app.markers_ns = vec![1, 2];
        app.session.finish_live(
            StopReason::UserStopped,
            Knowledge::Known(dropped),
            Knowledge::Known(0),
            Knowledge::Unknown,
        );
        // The built-in writer embeds terminal statistics in its own PCAPNG.
        let embedded = dir.0.join(format!("embedded-{dropped}.pcapng"));
        assert!(app.start_capture_save(embedded.clone(), None, &ctx));
        wait_for_capture_save(&mut app, &ctx);
        let native = source::open(&embedded).unwrap();
        assert_eq!(native.capture_quality().dropped, Knowledge::Known(dropped));
        assert_eq!(crate::recording_marks::open(&embedded).kernel_dropped, None);
        app.load_file(native, embedded);
        app.session.restore_kernel_counter(Some(555));
        assert_eq!(app.session.capture_quality().dropped, Knowledge::Known(dropped));
        // An unchanged raw capture can only carry the report separately.
        let original = dir.0.join(format!("raw-{dropped}.pcap"));
        let bytes = include_bytes!("../../../fixtures/demo_traffic.pcap");
        std::fs::write(&original, bytes).unwrap();
        crate::recording_marks::save_as(&original, bytes.len() as u64, &[1, 2], Some(dropped)).unwrap();
        app.load_file(source::open(&original).unwrap(), original);
        for save in ["first", "second"] {
            let path = dir.0.join(format!("{save}-{dropped}.pcap"));
            assert!(app.start_capture_save(path.clone(), None, &ctx));
            wait_for_capture_save(&mut app, &ctx);
            assert!(app.file_issue.is_none(), "{}", app.status);
            let mut reopened = test_app();
            reopened.load_file(source::open(&path).unwrap(), path.clone());
            assert_eq!(reopened.markers_ns, [1, 2]);
            assert_eq!(reopened.session.companion_kernel_counter(false), Some(dropped));
            // A second hint must not overwrite the already bound counter.
            reopened.session.restore_kernel_counter(Some(555));
            assert_eq!(reopened.session.companion_kernel_counter(false), Some(dropped));
            let copy = dir.0.join(format!("copy-{save}-{dropped}.pcap"));
            std::fs::copy(&path, &copy).unwrap();
            let mut other = test_app();
            other.load_file(source::open(&copy).unwrap(), copy);
            assert!(other.markers_ns.is_empty());
            assert_eq!(other.session.capture_quality().dropped, Knowledge::Unknown);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            app = reopened;
        }
    }
}

#[test]
fn background_capture_save_freezes_resident_prefix_and_keeps_workspace_interactive() {
    let tmp = TempDir::new("pa-resident-save");
    let destination = tmp.0.join("prefix.pcapng");
    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    let frame_count = app.session.packets.len();
    let generation = app.session_generation;
    let (resume, gate) = std::sync::mpsc::channel();
    app.capture_save_gate = Some(gate);
    app.capture_save_test_destination = Some(destination.clone());
    app.execute_palette_command(&ctx, command_palette::Command::SaveCapture);
    assert!(app.capture_save.is_some(), "{}", app.status);
    assert!(!app.start_capture_save(tmp.0.join("duplicate.pcapng"), None, &ctx));
    app.request_action(Action::Demo, &ctx);
    assert!(app.pending.is_none());
    assert_eq!(app.session_generation, generation);

    app.switch_to_packets(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 800.0))),
            ..Default::default()
        },
        |ctx| app.update_workspace(ctx, &mut frame, false),
    );
    assert!(visible_text(&output, |s| s == "正在保存抓包…").is_some());
    assert!(visible_text(&output, |s| s == "UDP").is_some());
    assert!(app.capture_save.is_some());
    assert!(!destination.exists());

    app.session
        .append_live(vec![capture_save_test_observation(5)])
        .unwrap();
    resume.send(()).unwrap();
    wait_for_capture_save(&mut app, &ctx);
    assert!(app.unsaved, "the newly arrived frame is unsaved");
    assert_eq!(
        source::open(&destination).unwrap().packets.len(),
        frame_count
    );
    assert_eq!(app.session.packets.len(), frame_count + 1);
}

#[test]
fn terminal_stats_without_new_frames_cancel_save_and_quit_in_either_order() {
    use protocol_analyzer_core::{Knowledge, StopReason};

    for stop_first in [true, false] {
        let tmp = TempDir::new("pa-save-stop");
        let path = tmp.0.join("before-stop.pcapng");
        let ctx = timeline_test_context();
        let mut app = capture_save_test_app();
        app.capture_session_started = true;
        let revision = app.session.data_revision();
        let (resume, gate) = std::sync::mpsc::channel();
        app.capture_save_gate = Some(gate);
        assert!(app.start_capture_save(path.clone(), Some(Action::Close), &ctx));
        let stop = platform::CaptureEvent::Finished {
            reason: StopReason::Completed,
            kernel_dropped: Knowledge::Known(12),
            queue_dropped: 0,
        };
        if stop_first {
            app.handle_capture_event(stop);
        } else {
            // The final preparation barrier can outlive the save worker.
            app.capture_finish_pending = Some(stop);
        }
        resume.send(()).unwrap();
        let output = ctx.run(Default::default(), |ctx| {
            wait_for_capture_save(&mut app, ctx)
        });
        assert!(!output.viewport_output[&egui::ViewportId::ROOT]
            .commands
            .contains(&egui::ViewportCommand::Close));
        if let Some(stop) = app.capture_finish_pending.take() {
            app.handle_capture_event(stop);
        }
        assert!(app.unsaved && app.pending.is_none() && app.file_issue.is_none());
        assert_eq!(app.session.data_revision(), revision);
        assert_eq!(app.session.capture_quality().dropped, Knowledge::Known(12));
        assert_eq!(
            source::open(&path).unwrap().capture_quality().dropped,
            Knowledge::Unknown
        );
    }
}

#[test]
fn terminal_stats_dirty_a_previously_saved_live_prefix() {
    use protocol_analyzer_core::{Knowledge, StopReason};

    let tmp = TempDir::new("pa-saved-prefix");
    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    app.capture_session_started = true;
    assert!(app.start_capture_save(tmp.0.join("prefix.pcapng"), None, &ctx));
    wait_for_capture_save(&mut app, &ctx);
    assert!(!app.unsaved);
    app.finish_capture(StopReason::Completed, Knowledge::Known(1), 0, None);
    assert!(app.unsaved);
}

#[test]
fn failed_save_preserves_clean_file_and_dirty_capture_and_cancels_replace() {
    let tmp = TempDir::new("pa-save-existing");
    let path = tmp.0.join("existing.pcap");
    std::fs::write(&path, b"existing").unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let ctx = timeline_test_context();
    for dirty in [false, true] {
        let mut app = capture_save_test_app();
        if !dirty {
            app.load_file(source::open(&fixture).unwrap(), fixture.clone());
        }
        assert_eq!(app.unsaved, dirty);
        let generation = app.session_generation;
        app.pending_dropped_open = Some(fixture.clone());
        assert!(app.start_capture_save(path.clone(), Some(Action::OpenDropped), &ctx));
        wait_for_capture_save(&mut app, &ctx);
        assert_eq!(app.file_issue.as_ref().unwrap().title, "无法保存抓包文件");
        assert_eq!(app.unsaved, dirty);
        assert_eq!(app.session_generation, generation);
        assert!(app.pending_dropped_open.is_none() && app.open_rx.is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"existing");
    }
}

#[test]
fn save_and_quit_waits_for_publication_and_aborts_on_failure() {
    for fail in [false, true] {
        let tmp = TempDir::new("pa-save-and-quit");
        let destination = tmp.0.join("before-quit.pcapng");
        if fail {
            std::fs::write(&destination, b"existing capture").unwrap();
        }
        let ctx = timeline_test_context();
        let mut shared = SharedAnalyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        shared.local = capture_save_test_app();
        let (resume, gate) = std::sync::mpsc::channel();
        shared.local.capture_save_gate = Some(gate);
        shared.local.capture_save_test_destination = Some(destination.clone());
        let mut frame = eframe::Frame::_new_kittest();
        let mut render = |shared: &mut SharedAnalyzer, close, events| {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 800.0))),
                events,
                ..Default::default()
            };
            if close {
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .events
                    .push(egui::ViewportEvent::Close);
            }
            ctx.run(input, |ctx| eframe::App::update(shared, ctx, &mut frame))
        };
        let commands = |output: egui::FullOutput| {
            output.viewport_output[&egui::ViewportId::ROOT]
                .commands
                .clone()
        };
        assert!(commands(render(&mut shared, true, vec![]))
            .contains(&egui::ViewportCommand::CancelClose));
        let modal = render(&mut shared, false, vec![]);
        let save = visible_text(&modal, |s| s == "另存抓包…").unwrap().center();
        for pressed in [true, false] {
            render(
                &mut shared,
                false,
                timeline_pointer(save, egui::PointerButton::Primary, pressed),
            );
        }
        assert!(shared.local.pending.is_none());
        assert!(matches!(
            shared.local.capture_save.as_ref().unwrap().deferred_action,
            Some(Action::Close)
        ));
        // The save belongs to the hidden local pane once the remote workspace is active.
        shared.local.remote.open = true;
        let blocked = commands(render(&mut shared, true, vec![]));
        assert!(blocked.contains(&egui::ViewportCommand::CancelClose));
        assert!(!blocked.contains(&egui::ViewportCommand::Close));
        resume.send(()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut closed = false;
        while shared.local.capture_save.is_some() {
            closed |= commands(render(&mut shared, false, vec![]))
                .contains(&egui::ViewportCommand::Close);
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !commands(render(&mut shared, false, vec![])).contains(&egui::ViewportCommand::Close)
        );
        assert_eq!(closed, !fail);
        assert_eq!(shared.local.unsaved, fail);
        if fail {
            let issue = shared.local.file_issue.as_ref().unwrap();
            assert_eq!(issue.title, "无法保存抓包文件");
            assert!(issue.guidance.is_some());
            assert!(issue
                .technical_detail
                .as_ref()
                .unwrap()
                .contains("before-quit.pcapng"));
            assert_eq!(std::fs::read(destination).unwrap(), b"existing capture");
        } else {
            assert!(destination.is_file());
            assert!(shared.local.file_issue.is_none());
        }
    }
}

#[test]
fn evidence_bundle_open_failure_shows_issue_and_retains_capture() {
    let mut app = focus_context_test_app();
    let ctx = timeline_test_context();
    let temp = TempDir::new("pa-evidence-issue");
    let path = temp.0.join("broken.pab");
    std::fs::write(&path, b"invalid evidence").unwrap();
    let generation = app.session_generation;
    app.open_evidence_bundle(path);
    assert_eq!(app.session_generation, generation);
    let issue = app.file_issue.as_ref().unwrap();
    assert_eq!(issue.title, "无法打开证据包");
    assert!(issue.guidance.is_some());
    assert!(issue
        .technical_detail
        .as_ref()
        .unwrap()
        .contains("broken.pab"));
    let render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 800.0))),
                ..Default::default()
            },
            |ctx| {
                app.workspace_header(ctx, false);
            },
        )
    };
    render(&mut app);
    let output = render(&mut app);
    assert!(visible_text(&output, |s| s == "无法打开证据包").is_some());
    assert!(visible_text(&output, |s| s == "技术详情").is_some());
    assert!(visible_text(&output, |s| s.contains("broken.pab")).is_none());
}

#[test]
fn unsaved_decision_cannot_be_replaced_by_another_action() {
    let mut app = test_app();
    app.unsaved = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    app.request_action(Action::Start, &ctx);
    app.request_action(Action::Demo, &ctx);
    assert!(matches!(app.pending, Some(Action::Start)));
    assert!(app.unsaved);
}

#[cfg(target_os = "macos")]
#[test]
fn pktap_phase_gives_stop_precedence_over_late_readiness() {
    use platform::CapturePhase;
    assert_eq!(
        CapturePhase::from_pktap(false, false),
        CapturePhase::Starting
    );
    assert_eq!(
        CapturePhase::from_pktap(false, true),
        CapturePhase::Capturing
    );
    assert_eq!(
        CapturePhase::from_pktap(true, false),
        CapturePhase::Stopping
    );
    assert_eq!(CapturePhase::from_pktap(true, true), CapturePhase::Stopping);
}

#[test]
fn failed_or_empty_capture_retains_existing_session() {
    let mut app = test_app();
    let count = app.session.packets.len();
    app.unsaved = true;
    app.finish_capture(
        protocol_analyzer_core::StopReason::Failed("授权取消".into()),
        protocol_analyzer_core::Knowledge::Unknown,
        0,
        Some(None),
    );
    assert_eq!(app.session.packets.len(), count);
    assert!(app.unsaved);
    app.finish_capture(
        protocol_analyzer_core::StopReason::UserStopped,
        protocol_analyzer_core::Knowledge::Unknown,
        0,
        Some(None),
    );
    assert_eq!(app.session.packets.len(), count);
    assert!(app.unsaved);
}

#[test]
fn recorded_interface_direction_reaches_detail_snapshot() {
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let size = (body.len() + 12) as u32;
        [
            kind.to_le_bytes().as_slice(),
            size.to_le_bytes().as_slice(),
            body,
            size.to_le_bytes().as_slice(),
        ]
        .concat()
    }
    let mut header = 0x1a2b3c4du32.to_le_bytes().to_vec();
    header.extend(1u16.to_le_bytes());
    header.extend(0u16.to_le_bytes());
    header.extend([0xff; 8]);
    let mut idb = 101u16.to_le_bytes().to_vec();
    idb.extend(0u16.to_le_bytes());
    idb.extend(65535u32.to_le_bytes());
    let mut bytes = block(0x0a0d0d0a, &header);
    bytes.extend(block(1, &idb));
    for flag in [1u32, 2] {
        let mut epb = vec![0; 20];
        epb.extend(2u16.to_le_bytes());
        epb.extend(4u16.to_le_bytes());
        epb.extend(flag.to_le_bytes());
        epb.extend([0; 4]);
        bytes.extend(block(6, &epb));
    }
    let mut app = test_app();
    app.session = source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes).unwrap());
    assert_eq!(
        app.session.packet_direction(0),
        Some(protocol_analyzer_core::PacketDirection::Inbound)
    );
    assert_eq!(
        app.session.packet_direction(1),
        Some(protocol_analyzer_core::PacketDirection::Outbound)
    );
    assert_eq!(app.session.packet_direction(2), None);
    app.selected = Some(1);
    app.drawer_open = true;
    app.detail_snapshot = None;
    app.refresh_detail_snapshot();
    assert_eq!(
        app.detail_snapshot.as_ref().unwrap().direction,
        Some(protocol_analyzer_core::PacketDirection::Outbound)
    );
}

#[test]
fn process_capture_start_failure_and_empty_stop_have_clear_status() {
    let mut app = test_app();
    app.capture_session_started = false;
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::Failed(
            "已取消系统授权；原有数据保持不变".into(),
        ),
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Ok(None),
    });
    assert!(app.status.starts_with("已取消系统授权"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Ok(None),
    });
    assert!(app.status.contains("没有收到报文"));
    assert!(app.status.contains("显示和保存的仍是原有数据"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 3,
        recording: Ok(None),
    });
    assert!(app.status.contains("界面没有收到报文"));
    assert!(app.status.contains("丢弃 3 帧"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Err("test open error".into()),
    });
    assert_eq!(app.status, "无法关联原始录制");
    let issue = app.file_issue.as_ref().unwrap();
    assert_eq!(issue.title, "无法关联原始录制");
    assert_eq!(issue.technical_detail.as_deref(), Some("test open error"));
}

#[test]
#[ignore = "requires PA_REAL_PKTAP_CAPTURE pointing to the verified real sample"]
fn recorded_pktap_stream_populates_live_process_tracks() {
    let path = std::env::var_os("PA_REAL_PKTAP_CAPTURE").expect("set PA_REAL_PKTAP_CAPTURE");
    let mut stream = protocol_analyzer_core::PktapStream::new(std::fs::File::open(&path).unwrap());
    let mut frames = Vec::new();
    while let Some(frame) = stream.next_frame().unwrap() {
        frames.push(frame);
    }
    assert_eq!(frames.len(), 48);
    let mut app = test_app();
    app.handle_capture_event(platform::CaptureEvent::BatchWithEvidence {
        source: protocol_analyzer_core::SourceMetadata {
            backend: "recorded test".into(),
            interface: Some("lo0".into()),
            clock: None,
        },
        frames,
    });
    wait_for_preparation(&mut app);
    assert_eq!(app.session.packets.len(), 48);
    assert_eq!(
        (0..48)
            .filter(|&i| app.session.attribution(i).and_then(|a| a.process).is_some())
            .count(),
        46
    );
    assert_eq!(
        (0..48)
            .filter(|&i| app.session.packet_direction(i).is_some())
            .count(),
        48
    );
    app.follow_latest();
    app.ensure_tracks();
    let groups = &app.track_cache.as_ref().unwrap().groups;
    assert!(groups.iter().any(|group| group.label.contains("Python")));
    assert!(groups.iter().any(|group| group.label == "进程未知"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Ok(Some(std::fs::File::open(&path).unwrap())),
    });
    wait_for_preparation(&mut app);
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let output = std::env::temp_dir().join(format!(
        "pa-ui-recording-{}-{unique}.pcapng",
        std::process::id()
    ));
    app.session.save_new(&output).unwrap();
    assert_eq!(
        std::fs::read(&output).unwrap(),
        std::fs::read(&path).unwrap()
    );
    let reopened = source::open(&output).unwrap();
    assert_eq!(reopened.packets.len(), 48);
    assert_eq!(
        (0..48)
            .filter(|&i| reopened.attribution(i).and_then(|a| a.process).is_some())
            .count(),
        46
    );
    std::fs::remove_file(output).unwrap();
}

#[test]
fn chart_grid_keeps_absolute_bin_edges_when_view_slides() {
    let first = plot_ui::stable_grid((10.02, 19.88), 100);
    let shifted = plot_ui::stable_grid((10.03, 19.89), 100);
    assert_eq!(first, shifted);
    let sample = 15.123;
    assert_eq!(
        ((sample - first.start) / first.step).floor(),
        ((sample - shifted.start) / shifted.step).floor()
    );
    let moved = plot_ui::stable_grid((10.24, 20.10), 100);
    assert_eq!(first.step, moved.step);
    let first_absolute_edge =
        first.start + ((sample - first.start) / first.step).floor() * first.step;
    let moved_absolute_edge =
        moved.start + ((sample - moved.start) / moved.step).floor() * moved.step;
    assert!((first_absolute_edge - moved_absolute_edge).abs() < 1e-9);
}

#[test]
fn absolute_bins_preserve_empty_time_intervals_and_frame_counts() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let session = source::open(&path).unwrap();
    let grid = plot_ui::stable_grid((0.0, 1.4), 28);
    let counts = session.time_bins(
        session.active_section,
        grid.start,
        grid.start + grid.step * grid.bins as f64,
        grid.bins,
    );
    assert_eq!(counts.iter().sum::<usize>(), 7);
    assert!(counts.contains(&0));
}

#[test]
fn chart_reuses_prepared_geometry_for_selection_and_animation_repaints() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.view = (2.02, 11.98);
    let render = |app: &mut Analyzer| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
        });
    };
    render(&mut app);
    let (builds, _) = app.plot_context.stats();
    assert_eq!(builds, 1);
    app.selection = Some((4.0, 6.0));
    for _ in 0..5 {
        render(&mut app);
    }
    let (after, hits) = app.plot_context.stats();
    assert_eq!(after, builds);
    assert!(hits >= 5);
    app.view = (2.03, 11.99);
    render(&mut app);
    assert_eq!(
        app.plot_context.stats().0,
        builds,
        "moving within the same absolute bins reuses geometry"
    );
    app.chart_style = ChartStyle::Line;
    render(&mut app);
    assert_eq!(app.plot_context.stats().0, builds + 1);
}

#[test]
fn ruler_ticks_adapt_to_width_and_chevrons_track_context_edges() {
    use super::timeline_ui::{clipped_sides, ruler_ticks};
    assert_eq!(ruler_ticks((0.0, 10.0), 640.0, true), vec![0.0, 5.0, 10.0]);
    assert_eq!(
        ruler_ticks((0.0, 10.0), 640.0, false),
        vec![0.0, 2.0, 4.0, 6.0, 8.0, 10.0]
    );
    assert_eq!(ruler_ticks((-2.0, 8.0), 80.0, true), vec![0.0, 5.0]);
    assert_eq!(clipped_sides((2.0, 8.0), (0.0, 10.0)), (false, false));
    assert_eq!(clipped_sides((-1.0, 8.0), (0.0, 10.0)), (true, false));
    assert_eq!(clipped_sides((12.0, 4.0), (0.0, 10.0)), (false, true));
    assert_eq!(clipped_sides((-1.0, 11.0), (0.0, 10.0)), (true, true));
}

#[test]
fn overview_hit_testing_and_zoom_match_frame_geometry() {
    use super::timeline_ui::{overview_part, zoom_context};
    let band = Rect::from_min_size(egui::pos2(100.0, 20.0), egui::vec2(800.0, 22.0));
    let context = (0.0, 10.0);
    let view = (2.0, 6.0);
    assert_eq!(
        overview_part(egui::pos2(120.0, 30.0), band, context, view),
        Some(OverviewPart::Background)
    );
    assert_eq!(
        overview_part(egui::pos2(261.0, 30.0), band, context, view),
        Some(OverviewPart::Left)
    );
    assert_eq!(
        overview_part(egui::pos2(500.0, 30.0), band, context, view),
        Some(OverviewPart::Frame)
    );
    assert_eq!(
        overview_part(egui::pos2(579.0, 30.0), band, context, view),
        Some(OverviewPart::Right)
    );
    assert_eq!(
        overview_part(egui::pos2(500.0, 10.0), band, context, view),
        None
    );
    assert_eq!(zoom_context(context, 2.5, 0.5), (1.25, 6.25));
    assert_eq!(zoom_context((1.25, 6.25), 2.5, 2.0), context);
}

#[test]
fn overview_context_wheel_does_not_change_view_or_follow() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.overview_context = Some((0.0, 20.0));
    app.follow_live = true;
    let view = app.view;
    let selection = app.selection;
    let mut run = |events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
        });
    };
    run(vec![]);
    run(vec![
        egui::Event::PointerMoved(egui::pos2(500.0, 35.0)),
        egui::Event::Zoom(2.0),
    ]);
    assert_eq!(app.view, view);
    assert_eq!(app.selection, selection);
    assert!(app.follow_live);
    let context = app.overview_context.unwrap();
    assert!((context.1 - context.0 - 10.0).abs() < 1e-9);
}

#[test]
fn overview_background_frame_and_edges_have_separate_effects() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.overview_context = Some((0.0, 16.0));
    app.view = (4.0, 8.0);
    app.follow_live = true;
    let selection = app.selection;
    let run = |app: &mut Analyzer, events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
        });
    };
    let event = |position, pressed| egui::Event::PointerButton {
        pos: position,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::default(),
    };
    run(&mut app, vec![]);
    let chart_left = 8.0 + timeline_ui::track_gutter(984.0);
    let start = egui::pos2(chart_left + 10.0, 38.0);
    let end = egui::pos2(chart_left + 110.0, 38.0);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    run(&mut app, vec![egui::Event::PointerMoved(end)]);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert_eq!(app.view, (4.0, 8.0));
    assert!(app.follow_live);
    assert!(app.overview_context.unwrap().0 < 0.0);
    assert_eq!(app.selection, selection);
    app.overview_context = Some((0.0, 16.0));
    let start = egui::pos2(chart_left + (992.0 - chart_left) * 0.375, 38.0);
    let end = start + egui::vec2(45.0, 0.0);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    run(&mut app, vec![egui::Event::PointerMoved(end)]);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert!(app.view.0 > 4.0 && (app.view.1 - app.view.0 - 4.0).abs() < 1e-9);
    assert_eq!(app.overview_context, Some((0.0, 16.0)));
    assert!(!app.follow_live);
    assert_eq!(app.selection, selection);
    app.view = (4.0, 8.0);
    let chart_left = 8.0 + timeline_ui::track_gutter(984.0);
    let left_handle = chart_left + (992.0 - chart_left) * 0.25 + 3.0;
    let start = egui::pos2(left_handle, 38.0);
    let end = egui::pos2(left_handle + 42.0, 38.0);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    run(&mut app, vec![egui::Event::PointerMoved(end)]);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert!(app.view.0 > 4.0);
    assert_eq!(app.view.1, 8.0);
    assert_eq!(app.selection, selection);
}

#[test]
fn track_click_only_hits_nearby_observed_frames() {
    let entries = vec![(7, 1.0, "TCP".into()), (42, 2.0, "UDP".into())];
    assert_eq!(nearest_track_frame(&entries, 1.05, 0.1), Some(7));
    assert_eq!(nearest_track_frame(&entries, 1.5, 0.1), None);
    assert_eq!(nearest_track_frame(&[], 1.0, 0.1), None);
    let duplicates = vec![
        (7, 1.0, "TCP".into()),
        (8, 1.0, "UDP".into()),
        (9, 2.0, "ARP".into()),
    ];
    assert_eq!(nearest_track_frame(&duplicates, 1.0, 0.0), Some(7));
    assert_eq!(nearest_track_frame(&duplicates, 1.5, 1.0), Some(7));
}

#[test]
fn application_track_pointer_click_and_drag_use_the_same_time_axis() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let group = TrackGroup {
        label: "example".into(),
        entries: vec![(4, 5.0, "TCP".into())],
        density_cache: Default::default(),
        geometry_cache: Default::default(),
    };
    let mut actions = Vec::new();
    let mut run = |events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                if let Some(action) = draw_traffic_row(
                    ui,
                    &group,
                    (0.0, 10.0),
                    None,
                    false,
                    TrackScope::App(Some(source::AppKey {
                        effective: false,
                        pid: None,
                        name: Some("example".into()),
                    })),
                    100,
                    ChartStyle::Bars,
                ) {
                    actions.push(action);
                }
            });
        });
    };
    let press = |position, pressed| egui::Event::PointerButton {
        pos: position,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::default(),
    };
    let center = egui::pos2((8.0 + timeline_ui::track_gutter(984.0) + 992.0) * 0.5, 50.0);
    run(vec![]);
    run(vec![egui::Event::PointerMoved(center), press(center, true)]);
    run(vec![
        egui::Event::PointerMoved(center),
        press(center, false),
    ]);
    let start = egui::pos2(280.0, 50.0);
    let end = egui::pos2(720.0, 50.0);
    run(vec![egui::Event::PointerMoved(start), press(start, true)]);
    run(vec![egui::Event::PointerMoved(end)]);
    run(vec![egui::Event::PointerMoved(end), press(end, false)]);
    drop(run);
    assert!(actions.iter().any(|a| a.clicked && a.frame == Some(4)));
    assert!(actions.iter().any(|a| a.drag_start.is_some()));
    assert!(actions
        .iter()
        .any(|a| a.drag_finished && a.drag_time.is_some()));
}

#[test]
fn indexed_lane_drag_detaches_follow_and_preserves_absolute_range_during_append() {
    let frame = source::sample().raw(0).unwrap();
    let capture_source = protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    };
    let observation = |second: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(second * 1_000_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: frame.len() as u32,
        data: frame.clone(),
    };
    let mut session = Session::new_live(capture_source.clone()).unwrap();
    session
        .append_live_evidenced(
            (10..=60)
                .map(observation)
                .map(attributed_test_frame)
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.load(session, "synthetic".into());
    app.capture_session_started = true;
    app.follow_latest();
    let scope = TrackScope::App(packet_app_key(&app.session, 0));
    app.set_scope(scope.clone());
    let live_view = app.view;
    let latest = app
        .session
        .time_bounds(app.session.active_section)
        .unwrap()
        .1;
    assert!(live_view.1 > latest, "fixture needs a live tail");
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    test_expand_process_names(&ctx, &app);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.update_capture(ctx);
                egui::CentralPanel::default().show(ctx, |ui| app.timeline_tracks(ui));
            },
        )
    };
    let first = render(&mut app, Vec::new());
    let lane = visible_pid_lane(&first, 900.0);
    let start = egui::pos2(lane.left() + 260.0, lane.center().y);
    let end = egui::pos2(lane.left() + 690.0, lane.center().y);
    let event = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    assert!(app.follow_live, "a press alone does not leave follow");
    render(&mut app, vec![egui::Event::PointerMoved(end)]);
    assert!(
        !app.follow_live,
        "dragging the indexed lane detaches follow"
    );
    assert_eq!(app.view, live_view);
    assert!(((app.view.1 - app.view.0) - (live_view.1 - live_view.0)).abs() < 1e-9);
    assert!(app.track_scope == scope);
    let selection = app.selection.expect("visible range during drag");

    app.handle_capture_event(platform::CaptureEvent::Batch {
        source: capture_source,
        observations: vec![observation(70), observation(9)],
    });
    wait_for_preparation(&mut app);
    render(&mut app, Vec::new());
    assert_eq!(app.session.duration(), 60.0);
    assert_eq!(app.session.packets.last().unwrap().time, -1.0);
    assert_eq!(app.view, live_view);
    assert_eq!(app.selection, Some(selection));

    render(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert!(!app.follow_live && app.track_drag_start.is_none());
    let committed = app.selection.unwrap();
    assert!((committed.0 - selection.0).abs() < 1e-9);
    assert!((committed.1 - selection.1).abs() < 1e-9);
    let expected = app
        .session
        .time_indices(app.session.active_section, committed.0, committed.1)
        .collect::<Vec<_>>();
    assert!(!expected.is_empty());
    assert_eq!(app.filtered_page(0, expected.len()), expected);
}

#[test]
fn timeline_packet_click_inspects_without_changing_replay_or_view() {
    let mut app = test_app();
    app.view = (0.0, app.session.duration());
    app.selection = None;
    app.replay_active = true;
    app.playing = true;
    let time = app.session.packets[10].time;
    app.playhead = time * 0.5;
    app.selected = None;
    let view = app.view;
    let playhead = app.playhead;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            },
        )
    };
    let first = render(&mut app, Vec::new());
    let plot = first
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG => Some(r.rect),
            _ => None,
        })
        .expect("primary timeline plot");
    let pos = egui::pos2(
        plot.left() + plot.width() * (time / view.1) as f32,
        plot.center().y,
    );
    let event = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(&mut app, vec![egui::Event::PointerMoved(pos), event(true)]);
    render(&mut app, vec![egui::Event::PointerMoved(pos), event(false)]);
    assert!(app.drawer_open && app.playing);
    assert_eq!(app.selected, Some(10));
    assert_eq!(app.playhead, playhead);
    assert_eq!(app.view, view);
    assert_eq!(app.selection, None);
}

fn render_main_timeline(
    app: &mut Analyzer,
    ctx: &egui::Context,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
        },
    )
}

fn timeline_test_context() -> egui::Context {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx
}

fn main_timeline_rect(output: &egui::FullOutput) -> Rect {
    output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG => Some(r.rect),
            _ => None,
        })
        .expect("main timeline chart")
}

fn timeline_pointer(pos: Pos2, button: egui::PointerButton, pressed: bool) -> Vec<egui::Event> {
    vec![
        egui::Event::PointerMoved(pos),
        egui::Event::PointerButton {
            pos,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        },
    ]
}

#[test]
fn timeline_ruler_drag_pauses_and_clamps_even_when_crossing_into_content() {
    let mut app = test_app();
    app.set_scope(TrackScope::App(None));
    app.selection = Some((3.0, 5.0));
    app.playing = true;
    app.replay_active = true;
    app.playhead = 3.2;
    app.replay_cursor = Some((3.2, 32));
    app.selected_field = Some((0, 4));
    app.drawer_open = true;
    let selected = app.selected;
    let view = app.view;
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let point = |time: f64, y| {
        egui::pos2(
            chart.left() + chart.width() * ((time - view.0) / (view.1 - view.0)) as f32,
            y,
        )
    };
    let start = point(3.1, chart.top() - 8.0);
    let inside = point(4.25, chart.center().y);
    let beyond = point(5.5, chart.center().y);
    let final_position = point(4.75, chart.center().y);
    let primary = egui::PointerButton::Primary;

    render_main_timeline(&mut app, &ctx, timeline_pointer(start, primary, true));
    assert!((app.playhead - 3.1).abs() < 1e-6);
    assert!(!app.playing);
    assert_eq!(app.replay_cursor, None);
    let during = render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(inside)]);
    assert!((app.playhead - 4.25).abs() < 1e-6);
    let snapped_inside = pixel_edge(inside.x, 1.0);
    assert!(during.shapes.iter().any(|shape| match &shape.shape {
        egui::Shape::LineSegment { points, stroke } if stroke.color == PURPLE => {
            (points[0].x - snapped_inside).abs() < 0.01
                && (points[1].x - snapped_inside).abs() < 0.01
        }
        _ => false,
    }));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(beyond)]);
    assert_eq!(app.playhead, 5.0);
    assert!(app
        .filtered
        .iter()
        .all(|&id| app.session.packets[id].time >= 3.0 && app.session.packets[id].time < 5.0));
    let mut release = timeline_pointer(final_position, primary, false);
    release.push(egui::Event::PointerMoved(beyond));
    render_main_timeline(&mut app, &ctx, release);
    let stopped = app.playhead;
    assert!((stopped - 4.75).abs() < 1e-6);
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(beyond)]);
    assert_eq!(app.playhead, stopped);
    assert!(app.replay_active && !app.playing);
    assert!(app.timeline_press.is_none());
    assert_eq!(app.selection, Some((3.0, 5.0)));
    assert_eq!(app.view, view);
    assert!(app.track_scope == TrackScope::App(None));
    assert_eq!(app.selected, selected);
    assert_eq!(app.selected_field, Some((0, 4)));
    assert!(app.drawer_open);
    app.replay_start();
    assert_eq!(app.playhead, stopped, "explicit play resumes from the seek");
}

#[test]
fn timeline_ruler_click_and_content_drag_keep_their_press_targets() {
    let mut app = test_app();
    app.selection = None;
    app.replay_start();
    app.replay_active = true;
    app.playing = false;
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let primary = egui::PointerButton::Primary;
    let content = egui::pos2(chart.left() + 120.0, chart.top() + 1.0);
    let ruler = egui::pos2(content.x, chart.top() - 1.0);
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, true));
    render_main_timeline(&mut app, &ctx, timeline_pointer(content, primary, false));
    let playhead = Analyzer::x_time(chart, ruler.x, app.view);
    assert_eq!(app.playhead, playhead);
    assert!(app.replay_active && !app.playing);
    assert!(!app.drawer_open);

    let end = egui::pos2(chart.right() - 130.0, ruler.y);
    render_main_timeline(&mut app, &ctx, timeline_pointer(content, primary, true));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(end)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(end, primary, false));
    let selection = (playhead, Analyzer::x_time(chart, end.x, app.view));
    assert_eq!(app.selection, Some(selection));
    assert_eq!(app.playhead, playhead);
    assert!(!app.playing);
}

#[test]
fn timeline_ruler_preserves_pointer_anchored_zoom_and_secondary_pan() {
    let mut app = test_app();
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let pos = egui::pos2(chart.center().x, chart.top() - 7.0);
    let anchor = Analyzer::x_time(chart, pos.x, app.view);
    render_main_timeline(
        &mut app,
        &ctx,
        vec![egui::Event::PointerMoved(pos), egui::Event::Zoom(1.25)],
    );
    let zoomed = app.view;
    assert!((zoomed.1 - zoomed.0 - 8.0).abs() < 1e-9);
    assert!((Analyzer::x_time(chart, pos.x, zoomed) - anchor).abs() < 1e-9);

    let end = egui::pos2(pos.x + 70.0, chart.center().y);
    let secondary = egui::PointerButton::Secondary;
    render_main_timeline(&mut app, &ctx, timeline_pointer(pos, secondary, true));
    assert_eq!(app.view, zoomed);
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(end)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(end, secondary, false));
    let settled = app.view;
    assert!(settled.0 < zoomed.0);
    assert!((settled.1 - settled.0 - (zoomed.1 - zoomed.0)).abs() < 1e-9);
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(pos)]);
    assert_eq!(app.view, settled);
    assert_eq!(app.selection, Some((3.0, 5.0)));
    assert!(!app.replay_active);
}

#[test]
fn timeline_ruler_is_inert_during_live_capture_finalization() {
    let mut app = test_app();
    let frame = app.session.raw(0).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            [0, 10]
                .map(|seconds| protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(seconds),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: frame.len() as u32,
                    data: frame.clone(),
                })
                .into(),
        )
        .unwrap();
    app.load(session, "synthetic".into());
    app.follow_latest();
    app.prepare_outstanding = 1;
    let view = app.view;
    let playhead = app.playhead;
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let midpoint = 5.0;
    let fraction = ((midpoint - view.0) / (view.1 - view.0)) as f32;
    let ruler = egui::pos2(chart.left() + chart.width() * fraction, chart.top() - 8.0);
    let content = egui::pos2(chart.center().x, chart.center().y);
    let primary = egui::PointerButton::Primary;
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, true));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(content)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(content, primary, false));
    assert!(!app.replay_active && !app.playing);
    assert!(app.follow_live);
    assert_eq!(app.view, view);
    assert_eq!(app.playhead, playhead);
    assert_eq!(app.selection, None);

    app.prepare_outstanding = 0;
    app.replay_start();
    app.replay_active = true;
    app.playing = false;
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, true));
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, false));
    assert!(app.replay_active && !app.playing);
    assert!(app.playhead < playhead);
}

#[test]
#[ignore = "synthetic performance assay"]
fn synthetic_track_pan_cost() {
    let mut app = test_app();
    let frame = source::sample().raw(0).unwrap();
    let metadata = protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(metadata).unwrap();
    for chunk in 0..10u64 {
        let observations = (0..3000u64)
            .map(|i| protocol_analyzer_core::Observation {
                timestamp_ticks: Some((chunk * 3000 + i) * 1000),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: frame.len() as u32,
                data: frame.clone(),
            })
            .collect();
        session.append_live(observations).unwrap();
    }
    app.session = session;
    app.follow_live = false;
    app.view = (5.0, 15.0);
    app.ensure_tracks();
    app.view = (5.1, 15.1);
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    let started = Instant::now();
    app.ensure_tracks();
    let incremental = started.elapsed();
    app.track_cache = None;
    let started = Instant::now();
    app.ensure_tracks();
    let rebuild = started.elapsed();
    eprintln!(
        "synthetic_track_pan packets=30000 visible=10000 incremental_us={} rebuild_us={}",
        incremental.as_micros(),
        rebuild.as_micros()
    );
}

#[test]
fn background_capture_commits_batches_before_terminal_barrier_and_save() {
    let mut app = test_app();
    app.capture_session_started = false;
    let frame = source::sample().raw(0).unwrap();
    let metadata = protocol_analyzer_core::SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    };
    for i in 0..12u64 {
        app.handle_capture_event(platform::CaptureEvent::Batch {
            source: metadata.clone(),
            observations: vec![protocol_analyzer_core::Observation {
                timestamp_ticks: Some(i * 1_000),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: frame.len() as u32,
                data: frame.clone(),
            }],
        });
    }
    app.handle_capture_event(platform::CaptureEvent::Finished {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
    });
    assert!(app.capture_busy());
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while app.capture_busy() && Instant::now() < deadline {
        app.drain_preparations();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(!app.capture_busy());
    assert!(!app.capture_ingest_failed);
    assert_eq!(app.session.packets.len(), 12);
    assert!(app.unsaved);
    let path = std::env::temp_dir().join(format!(
        "pa-background-{}-{}.pcapng",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    app.session.save_new(&path).unwrap();
    let reopened = source::open(&path).unwrap();
    assert_eq!(reopened.packets.len(), 12);
    for i in 0..12 {
        assert_eq!(reopened.raw(i).unwrap(), frame);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn late_or_failed_open_does_not_replace_current_session() {
    let mut app = test_app();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let (tx, rx) = std::sync::mpsc::channel();
    app.open_rx = Some(rx);
    let old_generation = app.session_generation;
    app.load(source::sample(), "newer".into());
    tx.send((
        old_generation,
        "old.pcap".into(),
        OpenKind::Capture,
        Ok(OpenedData::Capture(Box::new(source::sample()))),
    ))
    .unwrap();
    app.poll_open(&ctx);
    assert_eq!(app.status, "newer");
    let generation = app.session_generation;
    let (tx, rx) = std::sync::mpsc::channel();
    app.open_rx = Some(rx);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    tx.send((
        generation,
        path.clone(),
        OpenKind::Capture,
        Err("invalid".into()),
    ))
    .unwrap();
    app.poll_open(&ctx);
    assert_eq!(app.session_generation, generation);
    assert!(app.status.contains("invalid"));

    app.unsaved = true;
    app.request_action(Action::RetryOpen, &ctx);
    assert!(matches!(app.pending, Some(Action::RetryOpen)));
    assert!(app.open_issue.is_some() && app.open_rx.is_none());
    app.pending = None;
    app.unsaved = false;
    app.request_action(Action::RetryOpen, &ctx);
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while app.open_rx.is_some() {
        app.poll_open(&ctx);
        assert!(Instant::now() < deadline, "retry did not return");
        std::thread::yield_now();
    }
    assert!(app.open_issue.is_none());
    assert!(matches!(&app.viewed_source, ViewedSource::File(opened) if opened == &path));
    assert_eq!(app.session.packets.len(), 7);
}

#[test]
fn indexed_capture_opens_the_archived_packet_domain_and_exports_a_gui_dropped_frame() {
    use protocol_analyzer_core::{Capture, Knowledge, PktapStream, SourceMetadata, StopReason};
    use std::{fs::File, time::Duration};

    struct ArchiveDirectory(PathBuf);
    impl Drop for ArchiveDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let work = ArchiveDirectory(std::env::temp_dir().join(format!(
        "pa-indexed-workspace-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&work.0).unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let bytes = std::fs::read(&fixture).unwrap();
    let original = Capture::from_bytes(bytes.clone()).unwrap();
    let mut input = PktapStream::new(bytes.as_slice());
    let mut delivered = Vec::new();
    while let Some(frame) = input.next_frame().unwrap() {
        delivered.push(frame);
    }
    let dropped = 1;
    delivered.remove(dropped);

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    assert!(!app.index_next_capture);
    assert_eq!(
        app.session.indexed_checkpoint_status(),
        source::IndexedCheckpointStatus::Disabled
    );
    app.capture_index_requested = true;
    app.append_capture_batch(
        SourceMetadata {
            backend: "synthetic indexed fixture".into(),
            interface: None,
            clock: None,
        },
        CaptureBatch::Evidenced(delivered),
    );
    assert_eq!(
        app.session.indexed_checkpoint_status(),
        source::IndexedCheckpointStatus::Capturing
    );
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: StopReason::UserStopped,
        kernel_dropped: Knowledge::Unknown,
        queue_dropped: 1,
        recording: Ok(Some(File::open(&fixture).unwrap())),
    });
    wait_for_preparation(&mut app);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Pending
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        app.session.indexed_checkpoint_status(),
        source::IndexedCheckpointStatus::Ready
    );
    let archive_path = work.0.join("coursework.paindex");
    let wait_for_save = |app: &mut Analyzer| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.indexed_save_rx.is_some() && Instant::now() < deadline {
            app.poll_indexed_save();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.indexed_save_rx.is_none());
    };
    app.start_indexed_save(archive_path.clone(), &ctx);
    assert!(app.indexed_save_rx.is_some());
    assert!(app.unsaved);
    wait_for_save(&mut app);
    assert!(!app.unsaved);
    assert!(app.status.contains("已保存索引会话"));
    assert!(archive_path.join("snapshot").is_file());
    app.unsaved = true;
    app.start_indexed_save(archive_path.clone(), &ctx);
    wait_for_save(&mut app);
    assert!(app.unsaved);
    assert!(app.status.contains("无法另存索引会话"));

    let wait_for_open = |app: &mut Analyzer| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.open_rx.is_some() && Instant::now() < deadline {
            app.poll_open(&ctx);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.open_rx.is_none());
    };
    let previous = app.session_generation;
    let observed = app.session.packets.len();
    app.start_open(archive_path, OpenKind::SavedIndex, &ctx);
    wait_for_open(&mut app);
    assert_eq!(app.session_generation, previous);
    assert_eq!(app.session.packets.len(), observed);
    assert!(app.unsaved);
    theme::install_numeric_font(&ctx);
    app.initial_placement_pending = false;
    let mut eframe = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut eframe),
        )
    };
    render(&mut app);
    let shown = render(&mut app);
    for label in ["实收报文索引 6 条", "读取报文", "打开完整抓包"] {
        assert!(
            shown.shapes.iter().any(|shape| matches!(
                &shape.shape, egui::Shape::Text(text) if text.galley.text() == label
                    && shape.clip_rect.intersects(Rect::from_min_size(text.pos, text.galley.size()))
            )),
            "missing archive control {label}"
        );
    }
    assert_eq!(app.session_generation, previous);
    let archive = app.opened_index.as_mut().unwrap();
    assert_eq!(
        archive.capture_scope(),
        Some(source::SavedCapture::AuthoritativePcapng)
    );
    assert_eq!(archive.len(), observed);
    assert!(app.status.contains("实收报文索引 6 条"));
    archive.request_frame(dropped + 1, &ctx);
    let deadline = Instant::now() + Duration::from_secs(5);
    let preview = loop {
        if let Some(preview) = archive.poll_frame() {
            break preview;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(preview.number, dropped + 1);
    assert_eq!(
        preview.length as usize,
        app.session.raw(dropped).unwrap().len()
    );
    assert_eq!(preview.bytes.as_ref(), app.session.raw(dropped).unwrap());
    assert_ne!(preview.bytes.as_ref(), original.packets[dropped].data);
    app.request_action(Action::OpenArchiveCapture, &ctx);
    assert!(matches!(app.pending, Some(Action::OpenArchiveCapture)));
    assert!(app.open_rx.is_none());
    app.pending = None;
    app.execute_action(Action::OpenArchiveCapture, &ctx);
    wait_for_open(&mut app);
    assert!(app.opened_index.is_none());
    assert_eq!(app.session.packets.len(), observed + 1);
    assert_eq!(
        app.session.raw(dropped).unwrap(),
        original.packets[dropped].data
    );
    let subset = work.0.join("full-capture-ordinal.pcapng");
    app.session
        .selection_export_source(vec![dropped])
        .unwrap()
        .write_new(&subset)
        .unwrap();
    let reopened = source::open(&subset).unwrap();
    assert_eq!(reopened.packets.len(), 1);
    assert_eq!(reopened.raw(0).unwrap(), original.packets[dropped].data);

    let previous = app.session_generation;
    app.start_open(work.0.join("invalid.paindex"), OpenKind::SavedIndex, &ctx);
    wait_for_open(&mut app);
    assert_eq!(app.session_generation, previous);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("invalid.paindex"));
}

#[test]
fn recovered_index_preserves_current_session_and_offers_only_committed_preview() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use std::time::Duration;
    let mut app = test_app();
    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "synthetic private index fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let row = |marker| Observation {
        timestamp_ticks: Some(u64::from(marker) * 1_000_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 147,
        original_len: 512,
        data: vec![marker; 512],
    };
    session.append_live(vec![row(1)]).unwrap();
    let begin = Instant::now();
    session.service_indexed_checkpoint(begin);
    session.service_indexed_checkpoint(begin + Duration::from_secs(3));
    let deadline = Instant::now() + Duration::from_secs(5);
    while session.indexed_durable_frames() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(session.indexed_durable_frames(), 1);
    session.append_live(vec![row(2)]).unwrap();
    let path = session.indexed_cache_path().unwrap().to_owned();
    app.load(session, "synthetic live".into());
    app.unsaved = true;
    app.initial_placement_pending = false;
    let generation = app.session_generation;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let bounds = |output: &egui::FullOutput, label: &str| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => {
                let rect =
                    Rect::from_min_size(text.pos, text.galley.size()).intersect(shape.clip_rect);
                rect.is_positive().then_some(rect.center())
            }
            _ => None,
        })
    };
    render(&mut app, vec![]);
    let start = render(&mut app, vec![]);
    let settings = bounds(&start, "设置").unwrap();
    render(
        &mut app,
        timeline_pointer(settings, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(settings, egui::PointerButton::Primary, false),
    );
    let mut settings_view = render(&mut app, vec![]);
    let advanced = if let Some(pos) = bounds(&settings_view, "高级诊断") {
        pos
    } else {
        let anchor = bounds(&settings_view, "减弱界面动效")
            .or_else(|| bounds(&settings_view, "界面和文字大小"))
            .unwrap();
        for _ in 0..8 {
            settings_view = render(
                &mut app,
                vec![
                    egui::Event::PointerMoved(anchor),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: egui::vec2(0.0, -180.0),
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            if bounds(&settings_view, "高级诊断").is_some() {
                break;
            }
        }
        bounds(&settings_view, "高级诊断").unwrap()
    };
    render(
        &mut app,
        timeline_pointer(advanced, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(advanced, egui::PointerButton::Primary, false),
    );
    // Diagnostics expand below the scrollable settings viewport. Exercise the
    // same scroll a user needs before looking for the copy action.
    render(
        &mut app,
        vec![
            egui::Event::PointerMoved(advanced),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -360.0),
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    let mut menu = render(&mut app, vec![]);
    for _ in 0..24 {
        if bounds(&menu, "复制索引缓存路径").is_some() {
            break;
        }
        menu = render(&mut app, vec![]);
    }
    let copy = bounds(&menu, "复制索引缓存路径").unwrap();
    render(
        &mut app,
        timeline_pointer(copy, egui::PointerButton::Primary, true),
    );
    let copied = render(
        &mut app,
        timeline_pointer(copy, egui::PointerButton::Primary, false),
    );
    app.show_settings = false;
    assert!(copied
        .platform_output
        .commands
        .iter()
        .any(|command| matches!(
            command, egui::OutputCommand::CopyText(text) if text == path.to_str().unwrap()
        )));

    app.start_open(path, OpenKind::RecoveredIndex, &ctx);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.open_rx.is_some() && Instant::now() < deadline {
        app.poll_open(&ctx);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(app.session_generation, generation);
    assert!(app.unsaved);
    assert_eq!(app.session.packets.len(), 2);
    assert!(app.status.contains("已提交的实收报文 1 条"));
    render(&mut app, vec![]);
    let viewer = render(&mut app, vec![]);
    assert!(bounds(&viewer, "已提交的实收报文 1 条").is_some());
    assert!(bounds(&viewer, "打开完整抓包").is_none());
    assert!(bounds(&viewer, "打开已保存抓包").is_none());
    let read = bounds(&viewer, "读取报文").unwrap();
    render(
        &mut app,
        timeline_pointer(read, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(read, egui::PointerButton::Primary, false),
    );
    let index = app.opened_index.as_mut().unwrap();
    assert!(index.capture_path().is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    let preview = loop {
        if let Some(preview) = index.poll_frame() {
            break preview;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(preview.number, 1);
    assert_eq!(preview.length, 512);
    assert_eq!(preview.bytes.as_ref(), [1u8; 256]);

    let current = render(&mut app, vec![]);
    let enter = bounds(&current, "在工作台分页查看").unwrap();
    render(
        &mut app,
        timeline_pointer(enter, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(enter, egui::PointerButton::Primary, false),
    );
    assert!(matches!(app.pending, Some(Action::OpenIndexWorkbench)));
    assert_eq!(app.session_generation, generation);
    app.pending = None;
    app.execute_action(Action::OpenIndexWorkbench, &ctx);
    assert!(app.opened_index.as_ref().unwrap().workbench);
    assert_ne!(app.session_generation, generation);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let workspace = render(&mut app, vec![]);
        if bounds(&workspace, "实收顺序 · 共 1 条").is_some() {
            assert!(bounds(&workspace, "打开完整抓包").is_none());
            assert!(bounds(&workspace, "另存完整抓包…").is_none());
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn appearance_choice_applies_on_next_pass_without_writable_preferences() {
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.show_settings = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new("workbench-preferences"),
            WorkbenchPreferenceState {
                value: workbench_preferences::WorkbenchPreferences::default(),
                writable: false,
            },
        )
    });
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        )
    };
    let _ = render(vec![]);
    let output = render(vec![]);
    let point = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "130%" => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .expect("appearance size choice");
    let _ = render(timeline_pointer(point, egui::PointerButton::Primary, true));
    let _ = render(timeline_pointer(point, egui::PointerButton::Primary, false));
    let _ = render(vec![]);
    assert!((ctx.zoom_factor() - 1.3).abs() < 0.001);
    let prefs = ctx
        .data(|data| {
            data.get_temp::<WorkbenchPreferenceState>(egui::Id::new("workbench-preferences"))
        })
        .unwrap();
    assert_eq!(prefs.value.interface_scale, 130);
    assert!(!prefs.writable);
}

#[test]
fn settings_general_uses_three_segmented_tabs_and_subtracts_legacy_clutter() {
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.show_settings = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        )
    };
    let _ = render(vec![]);
    let settings = render(vec![]);
    let anchor = settings
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "减弱界面动效" => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .unwrap_or(Pos2::new(640.0, 400.0));
    let mut scrolled = settings.clone();
    for _ in 0..8 {
        if scrolled.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => text.galley.text() == "高级诊断",
            _ => false,
        }) {
            break;
        }
        scrolled = render(vec![
            egui::Event::PointerMoved(anchor),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -180.0),
                modifiers: egui::Modifiers::NONE,
            },
        ]);
    }
    let has_text = |needle: &str| {
        [&settings, &scrolled].into_iter().any(|out| {
            out.shapes.iter().any(|shape| match &shape.shape {
                egui::Shape::Text(text) => text.galley.text() == needle,
                _ => false,
            })
        })
    };
    for expected in ["通用", "采集", "远端", "界面与状态栏", "时间轴与轨道", "高级诊断"] {
        assert!(has_text(expected), "missing settings label {expected}");
    }
    for removed in [
        "使用紧凑窗口",
        "恢复宽窗口",
        "外观",
        "采集与存储",
        "远端采集",
    ] {
        assert!(!has_text(removed), "legacy clutter {removed} must stay subtracted");
    }
}

#[test]
fn overlapping_track_pan_matches_a_fresh_rebuild() {
    let mut incremental = test_app();
    add_address_test_track(
        &mut incremental,
        "192.0.2.2",
        "192.0.2.2",
        source::AddressDirection::Either,
    );
    incremental.view = (2.0, 8.0);
    incremental.ensure_tracks();
    for view in [(3.0, 9.0), (1.0, 7.0), (2.5, 5.5)] {
        incremental.view = view;
        incremental.track_cache.as_mut().unwrap().updated =
            Instant::now() - std::time::Duration::from_millis(100);
        incremental.ensure_tracks();
        let actual = incremental.track_cache.as_ref().unwrap();
        let snapshot = |groups: &[TrackGroup]| {
            groups
                .iter()
                .map(|g| (g.label.clone(), g.entries.clone()))
                .collect::<Vec<_>>()
        };
        let actual_groups = snapshot(&actual.groups);
        let actual_derived = snapshot(&actual.derived);
        incremental.track_cache = None;
        incremental.ensure_tracks();
        let fresh = incremental.track_cache.as_ref().unwrap();
        assert_eq!(actual_groups, snapshot(&fresh.groups));
        assert_eq!(actual_derived, snapshot(&fresh.derived));
    }
}

#[test]
fn course_sample_protocol_subtypes_are_exact_and_combine_with_scope() {
    let mut app = test_app();
    let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes.to_vec()).unwrap()),
        "课程样例".into(),
    );
    assert_eq!(app.session.packets.len(), 7);
    app.selected = Some(0);
    app.drawer_open = true;
    app.refresh_detail_snapshot();
    let detail = app.detail_snapshot.as_ref().unwrap();
    assert!(detail.source.contains("192.0.2.10"));
    assert!(detail.destination.contains("203.0.113.24"));
    assert!(!detail.layers.is_empty());
    assert!(detail
        .layers
        .iter()
        .any(|layer| layer.protocol == protocol_analyzer_core::ProtocolKind::Tcp));
    for (filter, expected) in [
        (FilterPredicate::Protocol("ICMP".into()), vec![2, 3, 4, 5]),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoRequest),
            vec![2],
        ),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoReply),
            vec![3],
        ),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::TimeExceeded),
            vec![4],
        ),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::DestinationUnreachable),
            vec![5],
        ),
        (FilterPredicate::Protocol("ARP".into()), vec![6]),
    ] {
        test_protocol_filter(&mut app, filter);
        app.rebuild_filter();
        assert_eq!(app.filtered, expected);
    }
    app.set_scope(TrackScope::App(packet_app_key(&app.session, 2)));
    test_protocol_filter(
        &mut app,
        FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoRequest),
    );
    app.rebuild_filter();
    assert_eq!(app.filtered, vec![2]);
}

#[test]
fn unified_filter_uses_one_condition_set_for_match_modes_replay_and_export() {
    let mut app = test_app();
    let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes.to_vec()).unwrap()),
        "filter fixture".into(),
    );
    add_address_test_track(
        &mut app,
        "IP · 任一",
        "0.0.0.0/0",
        source::AddressDirection::Either,
    );
    app.set_scope(TrackScope::Custom(0));
    let end = app.session.duration();
    app.selection = Some((0.0, end));
    app.rebuild_filter();
    let unfiltered = app.filtered_page(0, 20);
    assert!(unfiltered.contains(&0) && unfiltered.contains(&2));
    assert!(!unfiltered.contains(&6), "the selected range is half-open");

    app.activate_frame(0);
    let conditions = vec![
        FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("TCP".into()),
        },
        FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains("ICMP".into()),
        },
    ];
    app.apply_packet_filters(PacketFilterSet::new(FilterMode::All, conditions.clone()).unwrap());
    assert_eq!(app.filtered_len(), 0);
    assert_eq!(app.selected, Some(0));
    assert!(app.selection.is_some() && app.drawer_open);

    let either = PacketFilterSet::new(FilterMode::Any, conditions).unwrap();
    app.apply_packet_filters(either.clone());
    let expected = unfiltered
        .iter()
        .copied()
        .filter(|&id| matches!(app.session.packets[id].protocol.as_str(), "TCP" | "ICMP"))
        .collect::<Vec<_>>();
    assert!(expected.len() > 1 && expected.len() < unfiltered.len());
    assert_eq!(app.filtered_page(0, 20), expected);
    app.replay_seek(0.0);
    app.replay_cursor = None;
    for &id in &expected {
        app.replay_step(true);
        assert_eq!(app.replay_cursor.map(|(_, id)| id), Some(id));
    }
    app.replay_active = false;
    let request = app.prepare_selection_export().unwrap();
    assert_eq!(request.selection.filters, either);
    assert_eq!(request.selection.count, expected.len());
    let (_, mut exported) = app.selection_snapshot().unwrap();
    exported.sort_unstable();
    let mut expected = expected;
    expected.sort_unstable();
    assert_eq!(exported, expected);

    app.apply_packet_filters(PacketFilterSet::default());
    assert_eq!(app.filtered_page(0, 20), unfiltered);
    assert_eq!(app.selection, Some((0.0, end)));
    assert!(app.track_scope == TrackScope::Custom(0));
    assert_eq!(app.selected, Some(0));
    assert_eq!(request.selection.filters.mode(), FilterMode::Any);
}

#[test]
fn workspace_has_one_filter_entry_and_applies_and_clears_content_without_losing_selection() {
    use egui::{Event, Key, Modifiers, PointerButton};
    let mut app = test_app();
    let raw = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
    app.initial_placement_pending = false;
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(raw.to_vec()).unwrap()),
        "filter controls".into(),
    );
    let selection = Some((0.0, app.session.duration()));
    app.selection = selection;
    app.rebuild_filter();
    let all = app.filtered_page(0, 20);
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let bounds = |output: &egui::FullOutput, label: &str| {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(1.0)
                        .contains_rect(rect)
                        .then_some(rect.center())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let key = |key, modifiers| Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };
    let first = run(&mut app, vec![]);
    let entries = bounds(&first, "筛选");
    assert_eq!(entries.len(), 1);
    for old_entry in ["筛选报文", "条件 ▼", "所有协议", "筛选协议、地址或摘要"]
    {
        assert!(
            bounds(&first, old_entry).is_empty(),
            "duplicate entry {old_entry}"
        );
    }
    assert!(bounds(&first, "高级筛选…").is_empty());
    let toggle = entries[0];
    for pressed in [true, false] {
        run(
            &mut app,
            timeline_pointer(toggle, egui::PointerButton::Primary, pressed),
        );
    }
    let filtered = run(&mut app, vec![]);
    let advanced = bounds(&filtered, "高级筛选…");
    assert_eq!(advanced.len(), 1, "one advanced filter action");
    let pos = advanced[0];
    run(
        &mut app,
        timeline_pointer(pos, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(pos, PointerButton::Primary, false),
    );
    let open = run(&mut app, vec![]);
    assert!(
        !bounds(&open, "筛选数据包").is_empty(),
        "the single entry opens the builder"
    );
    run(&mut app, vec![key(Key::Escape, Modifiers::NONE)]);
    run(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
    assert!(
        app.command_palette.open,
        "Cmd+K now opens the floating Command Palette"
    );
    run(&mut app, vec![key(Key::Escape, Modifiers::NONE)]);
    assert!(!app.command_palette.open);
    // Let egui publish the toolbar's hit regions after the palette backdrop closes.
    let toolbar = run(&mut app, vec![]);
    let pos = bounds(&toolbar, "高级筛选…")[0];
    run(
        &mut app,
        timeline_pointer(pos, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(pos, PointerButton::Primary, false),
    );
    let reopened = run(&mut app, vec![]);
    assert!(
        !bounds(&reopened, "筛选数据包").is_empty(),
        "reopening advanced filter uses the same builder"
    );
    run(&mut app, vec![Event::Text("icmp".into())]);
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.filtered_page(0, 20), all);
    let edit = run(&mut app, vec![]);
    let apply = *bounds(&edit, "应用").last().unwrap();
    run(
        &mut app,
        timeline_pointer(apply, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(apply, PointerButton::Primary, false),
    );
    let result = run(&mut app, vec![]);
    assert_eq!(
        app.packet_filters.conditions(),
        &[FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains("icmp".into()),
        }]
    );
    assert_eq!(app.filtered_page(0, 20), [2, 3, 4, 5]);
    assert_eq!(app.selection, selection);
    let clear = bounds(&result, "清空")[0];
    run(
        &mut app,
        timeline_pointer(clear, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(clear, PointerButton::Primary, false),
    );
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.filtered_page(0, 20), all);
    assert_eq!(app.selection, selection);
}

#[test]
fn narrow_workspace_creates_named_track_through_the_grouped_editor() {
    use egui::{Event, PointerButton};
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let text_center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    let start = render(&mut app, vec![]);
    let mut click = |app: &mut Analyzer, display: &egui::FullOutput, label, text: Option<&str>| {
        let point = text_center(display, label);
        render(app, timeline_pointer(point, PointerButton::Primary, true));
        render(app, timeline_pointer(point, PointerButton::Primary, false));
        render(
            app,
            text.map(|text| Event::Text(text.to_owned()))
                .into_iter()
                .collect(),
        )
    };
    let editor = click(&mut app, &start, "＋ 新建轨道", None);
    let named = click(
        &mut app,
        &editor,
        "留空则按筛选条件自动命名",
        Some("验证轨道"),
    );
    let ready = click(
        &mut app,
        &named,
        "输入要匹配的地址、协议或摘要",
        Some("udp"),
    );
    let saved = click(&mut app, &ready, "应用", None);
    assert_eq!(app.custom_tracks.len(), 1);
    let track = &app.custom_tracks[0];
    assert_eq!(track.display_name(), "验证轨道");
    assert_eq!(
        packet_filter_ui::filter_label(&track.filter),
        "内容 包含 udp"
    );
    assert!(app.session.custom_track_ready(track.id));
    let manager = click(&mut app, &saved, "轨道管理", None);
    assert!(app.show_custom_tracks);
    assert!(text_center(&manager, "编辑").x < 780.0);
}

#[test]
fn live_custom_tracks_keep_exact_grouped_membership_and_stable_identity_across_lifecycle() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use source::AddressDirection::{Destination, Either, Source};

    let metadata = SourceMetadata {
        backend: "custom-rails".into(),
        interface: None,
        clock: None,
    };
    let template = source::sample().raw(0).unwrap();
    let observation = |ticks, src, dst| {
        let mut data = template.clone();
        data[26..30].copy_from_slice(&[10, 0, 0, src]);
        data[30..34].copy_from_slice(&[10, 0, 0, dst]);
        Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(2),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    };
    let mut session = Session::new_live(metadata.clone()).unwrap();
    session
        .append_live(vec![
            observation(100, 1, 9),
            observation(102, 2, 3),
            observation(104, 2, 9),
            observation(106, 1, 9),
            observation(108, 4, 3),
        ])
        .unwrap();
    let address = |direction, octet| FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction,
            matcher: format!("10.0.0.{octet}").parse().unwrap(),
        },
    };
    let a = PacketFilterSet::from_rows(vec![vec![address(Either, 1)]]).unwrap();
    let bc = PacketFilterSet::from_rows(vec![vec![address(Source, 2), address(Destination, 3)]])
        .unwrap();
    let combined = PacketFilterSet::from_rows(vec![
        vec![address(Either, 1)],
        vec![address(Source, 2), address(Destination, 3)],
    ])
    .unwrap();

    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    app.load(session, "test".into());
    assert!(app.quick_custom_tracks().is_empty());
    app.selected = Some(1);
    let quick = app.quick_custom_tracks();
    assert_eq!(quick.len(), 3);
    assert_eq!(quick[2].1, "10.0.0.2 → 10.0.0.3");
    assert_eq!(quick[2].2, bc);
    app.selected = None;
    let a_id = app.add_custom_track("A".into(), a.clone());
    let bc_id = app.add_custom_track("B→C".into(), bc.clone());
    let combined_id = app.add_custom_track("A 或 B→C".into(), combined);
    app.follow_latest();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let first = render(&mut app);
    assert!(first.shapes.iter().any(
        |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "轨道管理")
    ));
    assert!(!first.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "地址对照" || text.galley.text() == "平滑")));
    let ids = |app: &Analyzer, id| {
        app.indexed_lanes
            .iter()
            .find(|lane| lane.scope == PageScope::Custom(id))
            .unwrap()
            .view
            .points
            .as_ref()
            .unwrap()
            .iter()
            .map(|point| point.id)
            .collect::<Vec<_>>()
    };
    for _ in 0..3 {
        render(&mut app);
    }
    assert_eq!(ids(&app, a_id), [0, 3]);
    assert_eq!(ids(&app, bc_id), [1]);
    assert_eq!(ids(&app, combined_id), [0, 1, 3]);

    app.set_scope(TrackScope::Custom(bc_id));
    app.selection = Some((0.0, 4.0));
    app.rebuild_filter();
    assert_eq!(app.filtered_page(0, 8), [1]);
    app.commit_capture_batch(
        source::PreparedLiveBatch::plain(
            metadata,
            vec![
                observation(103, 2, 3),
                observation(107, 2, 9),
                observation(109, 1, 9),
                observation(110, 9, 1),
            ],
        )
        .unwrap(),
    );
    assert!(app.packet_query_pending());
    assert!(matches!(
        app.selection_snapshot(),
        Err("筛选中，请等当前查询完成后再导出。")
    ));
    for _ in 0..3 {
        render(&mut app);
    }
    assert_eq!(ids(&app, a_id), [0, 3, 7, 8]);
    assert_eq!(ids(&app, bc_id), [1, 5]);
    assert_eq!(ids(&app, combined_id), [0, 1, 5, 3, 7, 8]);
    assert_eq!(app.selection_snapshot().unwrap().1, [1, 5]);

    app.update_custom_track(bc_id, "更名".into(), bc);
    assert!(
        app.session.custom_track_ready(bc_id),
        "rename retains the exact postings"
    );
    for n in 0..12 {
        app.add_custom_track(format!("额外 {n}"), a.clone());
    }
    app.move_custom_track(bc_id, 13);
    render(&mut app);
    render(&mut app);
    assert!(!app
        .indexed_lanes
        .iter()
        .any(|lane| lane.scope == PageScope::Custom(bc_id)));
    assert!(
        app.session.custom_track_ready(bc_id),
        "offscreen selected track remains demanded"
    );
    assert_eq!(app.track_scope_label(), "更名");
    assert_eq!(app.selection_snapshot().unwrap().1, [1, 5]);

    app.update_custom_track(bc_id, "更名".into(), a);
    assert!(app.packet_query_pending());
    for _ in 0..3 {
        render(&mut app);
    }
    assert!(app.track_scope == TrackScope::Custom(bc_id));
    assert_eq!(app.selection, Some((0.0, 4.0)));
    assert_eq!(app.selection_snapshot().unwrap().1, [0, 3]);
    app.set_custom_track_visible(bc_id, false);
    assert!(app.track_scope == TrackScope::Overall);
    assert_eq!(app.selection, None);
    assert!(!app.session.custom_track_ready(bc_id));
    app.set_custom_track_visible(bc_id, true);
    assert!(app.custom_track(bc_id).unwrap().visible);
    app.delete_custom_track(bc_id);
    assert!(app.custom_track(bc_id).is_none());
    assert!(app.custom_track(a_id).is_some() && app.custom_track(combined_id).is_some());
    app.load(source::sample(), "new session".into());
    assert!(app.custom_track(a_id).is_some() && app.custom_track(combined_id).is_some());
    render(&mut app);
    assert!(app.session.custom_track_ready(a_id));
}

#[test]
fn selection_belongs_to_its_application_scope() {
    let mut app = test_app();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    app.session = source::open(&path).unwrap();
    app.view = (0.0, 1.2);
    let name = packet_app_name(&app.session, 0);
    assert!(name.contains("demo-curl"));
    app.set_scope(TrackScope::App(packet_app_key(&app.session, 0)));
    app.selection = Some((0.0, 0.2));
    app.rebuild_filter();
    assert_eq!(app.filtered, vec![0, 1]);
    assert_eq!(app.selection, Some((0.0, 0.2)));
    app.set_scope(TrackScope::App(None));
    assert_eq!(app.filtered, vec![6]);
    assert_eq!(app.selection, None);
}

#[test]
fn narrow_packet_row_keeps_direction_and_opens_frame_without_seeking() {
    let mut app = test_app();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    app.load(source::open(&fixture).unwrap(), "synthetic".into());
    app.filtered = vec![0];
    app.playing = true;
    app.replay_active = true;
    app.selected_field = Some((14, 1));
    let playhead = app.playhead;
    let view = app.view;
    let selection = app.selection;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(292.0, 380.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let first = run(&mut app, Vec::new());
    let text_shape = |label: &str| {
        first.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => Some(text.pos),
            _ => None,
        })
    };
    let arrow = text_shape("→").expect("compact row retains the endpoint direction");
    let source =
        text_shape("192.0.2.10:51514").expect("compact row retains the source address and port");
    let destination = text_shape("203.0.113.24:443")
        .expect("compact row retains the destination address and port");
    let frame = text_shape("#1").expect("visible source frame number");
    assert!(source.x < arrow.x && arrow.x < destination.x && destination.x < frame.x);
    let pos = frame + egui::vec2(2.0, 4.0);
    let pointer = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    run(
        &mut app,
        vec![egui::Event::PointerMoved(pos), pointer(true)],
    );
    run(&mut app, vec![pointer(false)]);
    assert_eq!(app.selected, Some(0));
    assert_eq!(app.selected_field, None);
    assert!(app.drawer_open && app.playing);
    assert_eq!(app.playhead, playhead);
    assert_eq!(app.view, view);
    assert_eq!(app.selection, selection);

    app.drawer_open = false;
    run(
        &mut app,
        vec![egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
    );
    assert!(app.drawer_open, "a focused packet opens with Enter");

    run(
        &mut app,
        vec![egui::Event::Key {
            key: egui::Key::F,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        }],
    );
    run(&mut app, vec![egui::Event::Text("udp".into())]);
    assert!(
        app.packet_filters.is_empty(),
        "typing a draft must not change the applied list"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn narrow_chrome_keeps_document_capture_and_feedback_distinct() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    ctx.set_style(style);
    let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0));
    let mut app = test_app();
    let long_name = format!("{}-course.pcapng", "segment-".repeat(40));
    let path = PathBuf::from("private-capture-directory").join(&long_name);
    app.load_file(source::sample(), path.clone());
    app.status = "已刷新网卡".into();
    app.capture.interface = "lo0".into();
    let input = || egui::RawInput {
        screen_rect: Some(screen),
        ..Default::default()
    };
    let _ = ctx.run(input(), |ctx| {
        app.workspace_header(ctx, false);
    });
    let output = ctx.run(input(), |ctx| {
        app.workspace_header(ctx, false);
    });
    let text_rect = |wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    Some(text.visual_bounding_rect())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {wanted}"))
    };
    let settings = text_rect("设置");
    let file = output.shapes.iter().find_map(|shape| match &shape.shape {
        egui::Shape::Text(text) if text.galley.text().starts_with("segment-") => {
            assert!(text.galley.elided, "long titles stay on one line");
            Some(text.visual_bounding_rect())
        }
        _ => None,
    }).expect("file title opens the menu");
    let start = text_rect("开始采集");
    let status = text_rect("已刷新网卡");
    assert!(file.left() > screen.left() && file.right() < start.left());
    assert!((file.center().y - start.center().y).abs() < 3.0);
    assert!(settings.right() <= screen.right() && start.right() < settings.left());
    assert!(status.top() > screen.bottom() - 32.0);
    for moved in ["远端工作台", "lo0", "采集条件", "另存抓包…", "轨道显示"] {
        assert!(
            output.shapes.iter().all(|shape| !matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == moved)),
            "unexpected top-level action {moved}"
        );
    }
    assert!(matches!(&app.viewed_source, ViewedSource::File(file) if file == &path));
    assert!(output.shapes.iter().all(|shape| !matches!(&shape.shape,
        egui::Shape::Text(text) if text.galley.text().contains("private-capture-directory"))));
}

#[test]
fn diagnostics_navigation_opens_connection_details_without_changing_scope() {
    use inspector_ui::AnalysisMode;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.inspector_embedded = true;
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    app.load_file(source::open(&fixture).unwrap(), fixture);
    app.selection = Some((0.0, 0.5));
    app.rebuild_filter();
    let original_range = app.selection;
    let original_ids = app.filtered_page(0, 10);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 720.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.show_workspace_navigation(ctx);
                app.show_embedded_inspector(ctx);
                egui::CentralPanel::default().show(ctx, |ui| app.show_main_workspace(ui, false));
            },
        )
    };
    let click = |app: &mut Analyzer, pos| {
        for pressed in [true, false] {
            render(
                app,
                timeline_pointer(pos, egui::PointerButton::Primary, pressed),
            );
        }
        render(app, vec![])
    };
    let start = render(&mut app, vec![]);
    let diagnostics = visible_text(&start, |text| text == "连接与诊断").unwrap();
    let results = click(&mut app, diagnostics.center());
    assert_eq!(app.main_view, MainView::Diagnostics);
    assert_eq!(app.diagnostics_mode, AnalysisMode::Connections);
    let y = visible_text(&results, |text| text == "双向连接")
        .unwrap()
        .center()
        .y;
    for label in ["协议事务", "异常诊断"] {
        assert!(
            (visible_text(&results, |text| text == label)
                .unwrap()
                .center()
                .y
                - y)
                .abs()
                < 1.0
        );
    }
    assert!(visible_text(&results, |text| text == "进程").is_none());
    let page = inspector_ui::completed_analysis(&app, &ctx, AnalysisMode::Connections);
    let row = &page.rows[0];
    let row_pos = visible_text(&results, |text| text == row.primary)
        .unwrap()
        .center();
    let details = click(&mut app, row_pos);
    assert_eq!(app.main_view, MainView::Diagnostics);
    assert!(app.analysis_row_active(&ctx, row));
    assert!(app.drawer_open && app.selected.is_none());
    let evidence = visible_text(&details, |text| text.starts_with("#1 · ")).unwrap();
    click(&mut app, evidence.center());
    assert_eq!(app.main_view, MainView::Packets);
    assert_eq!(app.selected, Some(0));
    assert!(app.analysis_row_active(&ctx, row));
    assert_eq!(app.selection, original_range);
    assert_eq!(app.filtered_page(0, 10), original_ids);
}

#[test]
fn diagnostics_connection_table_resolves_dns_and_filters_both_directions() {
    use inspector_ui::AnalysisMode;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let dns = source::open(&path).unwrap();
    let mut syn = synth_eth_ipv4_tcp(50500, 443, 0x02, 4096, &[]);
    syn[30..34].copy_from_slice(&[192, 0, 2, 1]);
    let mut syn_ack = synth_eth_ipv4_tcp(443, 50500, 0x12, 4096, &[]);
    syn_ack[26..34].copy_from_slice(&[192, 0, 2, 1, 10, 0, 0, 1]);
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            [dns.raw(0).unwrap(), dns.raw(1).unwrap(), syn, syn_ack]
                .into_iter()
                .enumerate()
                .map(|(i, data)| Observation {
                    timestamp_ticks: Some(i as u64),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: data.len() as u32,
                    data,
                })
                .collect(),
        )
        .unwrap();
    let ctx = timeline_test_context();
    let mut app = test_app();
    app.load(session, String::new());
    let range = Some((0.0, 4.0));
    app.selection = range;
    app.rebuild_filter();
    let key = app.packet_transport_flow_key(2).unwrap();
    let view = app.view;
    app.switch_analysis(&ctx, AnalysisMode::Connections);

    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 720.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.drain_inspector_actions(ctx);
                egui::CentralPanel::default().show(ctx, |ui| app.show_main_workspace(ui, false));
            },
        )
    };
    let mut results = render(&mut app, vec![]);
    for _ in 0..10 {
        if visible_text(&results, |text| text == "双向流量").is_some()
            && visible_text(&results, |text| text == "www.example.com").is_some()
        {
            break;
        }
        results = render(&mut app, vec![]);
    }
    assert!(visible_text(&results, |text| text == "双向连接").is_some());
    assert!(visible_text(&results, |text| text == "双向流量").is_some());
    let domain = visible_text(&results, |text| text == "www.example.com")
        .expect("DNS fallback from the session");
    let button = results
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "仅看此连接" => {
                let pos = text.visual_bounding_rect().center();
                ((pos.y - domain.center().y).abs() < 22.0).then_some(pos)
            }
            _ => None,
        })
        .expect("filter button on the resolved connection");
    for pressed in [true, false] {
        render(
            &mut app,
            timeline_pointer(button, egui::PointerButton::Primary, pressed),
        );
    }
    render(&mut app, vec![]);
    settle_test_query(&mut app);
    let packets = render(&mut app, vec![]);
    assert_eq!(app.main_view, MainView::Packets);
    assert_eq!(app.packet_filters, PacketFilterSet::for_transport_flow(key));
    assert_eq!(app.filtered_page(0, 4), [2, 3]);
    assert_eq!(app.selection, range);
    assert_eq!(app.view, view);
    assert!(visible_text(&packets, |text| text == "帧号").is_some());
}

#[test]
fn process_results_keep_unattributed_frames_selectable_after_named_processes() {
    use inspector_ui::AnalysisMode;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    app.load_file(source::open(&path).unwrap(), path);
    let page = inspector_ui::completed_analysis(&app, &ctx, AnalysisMode::Processes);
    let missing = page.rows.last().unwrap();
    assert_eq!(missing.primary, "归属未知");
    assert_eq!(missing.evidence_count, 1);
    app.activate_analysis_row(&ctx, missing);
    assert!(app.analysis_row_active(&ctx, missing));

    let process = page
        .rows
        .iter()
        .find(|row| row.primary == "demo-curl · 41001")
        .unwrap();
    app.activate_analysis_row(&ctx, process);
    let detail = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            assert!(app.show_analysis_inspector(ui));
        });
    });
    let labels: Vec<_> = detail
        .shapes
        .iter()
        .filter_map(|shape| {
            if let egui::Shape::Text(text) = &shape.shape {
                Some(text.galley.text())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        labels
            .iter()
            .filter(|label| label.contains("捕获记录的进程"))
            .count(),
        1
    );
    assert!(labels.contains(&"#1 · TCP"));
    assert!(labels.contains(&"#2 · UDP"));
    let clock = capture_clock::format_local(app.session.packet_timestamp_ns(1), 3, false).unwrap();
    assert!(labels.iter().any(|label| label.starts_with(clock.as_str())));
}

fn test_app() -> Analyzer {
    Analyzer {
        remote: crate::remote::Remote::default(),
        remote_complete: false,
        remote_header_only: false,
        remote_appending: false,
        remote_base_offset: 0,
        remote_catching_up: false,
        markers_ns:Vec::new(),
        remote_feed_error: None,
        workspace_remote: false,
        viewport_provider: None,
        session: source::sample(),
        viewed_source: ViewedSource::Example("测试数据"),
        view: (2.0, 12.0),
        view_span_draft: None,
        view_span_focus: false,
        view_span_error: false,
        previous_view: None,
        focused_selection: None,
        selection: Some((3.0, 5.0)),
        drag_start: None,
        drag_handle: None,
        timeline_press: None,
        chart_style: ChartStyle::Bars,
        inspector_tab: InspectorTab::Packet,
        selected_journey_event: None,
        link_cache: None,
        journey_finder: journey::JourneyFinder::default(),
        detail_snapshot: None,
        session_generation: 0,
        retis: None,
        follow_live: false,
        live_wall_anchor: None,
        last_live_filter_refresh: Instant::now(),
        plot_detail: plot_ui::PlotCache::default(),
        plot_overview: plot_ui::PlotCache::default(),
        plot_context: plot_ui::PlotCache::default(),
        timeline_hover_frac: None,
        topology_hover_frac: None,
        show_settings: false,
        show_comparison_guides: true,
        show_idle_tracks: false,
        index_next_capture: false,
        capture_index_requested: false,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        managed_config: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        pending_managed_open: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        managed_open_scope: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_preferences_path: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_preferences_error: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_draft: crate::recording_storage_view::RecordingStorageDraft::default(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_auto_pending_config: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_status: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_preview: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_inspection: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_release_review_rx: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_release_exec_rx: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_reviewed_release: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_release_notice: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_keep_rx: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        storage_keep_target: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        managed_reserved: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        managed_auto_policy: None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        managed_finishing: false,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        managed_seal_rx: None,
        live_window_seconds: 30.0,
        last_live_packet_at: None,
        magnetic_live_ready: false,
        magnetic_pan_overscroll: 0.0,
        pending_toast: None,
        command_palette: command_palette::State::default(),
        pending_scroll_to_selected: None,
        jump_flash_target: None,
        row_summary_cache: RowSummaryCache::default(),
        relations_cache: None,
        topology_cache: None,
        paged_map:Default::default(),
        review:Default::default(),
        investigation:Default::default(),
        remote_hydration: Default::default(),
        timeline_tracks_memo: TimelineTracksMemo::default(),
        pan_origin: None,
        overview_drag: None,
        overview_context: None,
        live_frame: None,
        track_drag_start: None,
        track_drag_projection: None,
        capture_filter_dirty: false,
        capture_filter_updated: Instant::now(),
        preparation: None,
        prepare_pending: std::collections::VecDeque::new(),
        prepare_outstanding: 0,
        prepare_next: 0,
        prepare_expected: 0,
        capture_finish_pending: None,
        prepare_barrier_required: false,
        journey: None,
        journey_rx: None,
        packet_filters: PacketFilterSet::default(),
        main_view: MainView::default(),
        diagnostics_mode: inspector_ui::AnalysisMode::Connections,
        diagnostics_summary: false,
        summary_hover_lock: SummaryHoverLock::default(),
        filter_panel_open: false,
        timeline_tracks_expanded: false,
        packet_quick_search: String::new(),
        packet_quick_search_focus: false,
        live_list_motion: LiveListMotionState::default(),
        pending_open_stream_disclosure: false,
        pending_pinned_filter: None,
        filtered: Vec::new(),
        packet_list_total: 0,
        indexed_filter: None,
        pending_frame_query: None,
        selected: Some(10),
        packet_from_analysis: false,
        selected_field: None,
        drawer_open: false,
        drawer_dismissal: DrawerDismissal::default(),
        drawer_presenter: drawer_presentation::Presenter::default(),
        drawer_alive: false,
        drawer_ready: false,
        drawer_fallback: false,
        inspector_embedded: false,
        inspector_auto_embedded: false,
        inspector_prefer_independent: false,
        viewport_embedded_unsupported: false,
        drawer_initial_size: None,
        initial_placement_pending: true,
        native_probe: None,
        custom_tracks: Vec::new(),
        next_custom_track: 0,
        show_custom_tracks: false,
        renaming_custom_track: None,
        reveal_custom_track: None,
        track_scope: TrackScope::Overall,
        packet_list_request: None,
        track_cache: None,
        indexed_catalog: None,
        indexed_lanes: Vec::new(),
        playing: false,
        playback_list_follow: true,
        replay_active: false,
        playhead: 17.9,
        replay_cursor: None,
        last_frame: Instant::now(),
        status: String::new(),
        demo_banner_dismissed: false,
        probe: None,
        unsaved: false,
        capture_save: None,
        capture_save_gate: None,
        capture_save_test_destination: None,
        pending: None,
        pending_dropped_open: None,
        save_dialog_intercept: None,
        #[cfg(test)]
        report_export_intercept: None,
        report_worker_gate: None,
        analysis_report_jobs: Vec::new(),
        analysis_report_copy_seq: 0,
        open_rx: None,
        opening: Default::default(),
        open_test_gate: None,
        open_issue: None,
        file_issue: None,
        opened_index: None,
        indexed_save_rx: None,
        pending_selection_export: None,
        selection_export_rx: None,
        capture: platform::CaptureController::default(),
        #[cfg(windows)]
        windows_monitor: None,
        capture_session_started: false,
        capture_ingest_failed: false,
        #[cfg(target_os = "macos")]
        active_paged_source: None,
        window_hidden_to_tray: false,
        #[cfg(windows)]
        close_cancelled: false,
        local_paged_override: None,
        local_cache_root_override: None,
        #[cfg(target_os = "macos")]
        test_menu_bar_companion: false,
    }
}

fn wait_for_preparation(app: &mut Analyzer) {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while app.capture_busy() && Instant::now() < deadline {
        app.drain_preparations();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(!app.capture_busy(), "capture preparation did not finish");
}
#[test]
fn egui_events_only_navigate_when_pointer_is_on_timeline() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.follow_live = true;
    let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 600.0),
            )),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
        });
    };
    run(
        &mut app,
        vec![
            egui::Event::PointerMoved(egui::pos2(100.0, 500.0)),
            egui::Event::Zoom(1.25),
        ],
    );
    assert_eq!(app.view, (2.0, 12.0));
    assert!(
        app.follow_live,
        "gesture outside timeline must not disable follow"
    );
    run(
        &mut app,
        vec![
            egui::Event::PointerMoved(egui::pos2(250.0, 40.0)),
            egui::Event::Zoom(1.25),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, 50.0),
                modifiers: egui::Modifiers::default(),
            },
        ],
    );
    assert!(
        ((app.view.1 - app.view.0) - 8.0).abs() < 1e-6,
        "pinch and wheel must not double zoom: {:?}",
        app.view
    );
    assert!(!app.follow_live, "timeline pinch exits follow");
    let old_view = app.view;
    run(
        &mut app,
        vec![
            egui::Event::PointerMoved(egui::pos2(250.0, 40.0)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(40.0, 0.0),
                modifiers: egui::Modifiers::default(),
            },
        ],
    );
    assert!(app.view.0 < old_view.0);
    assert!(((app.view.1 - app.view.0) - (old_view.1 - old_view.0)).abs() < 1e-9);
    assert_eq!(app.selection, Some((3.0, 5.0)));
    assert_eq!(app.selected, Some(10));
}
#[test]
fn unsaved_data_blocks_start() {
    let mut app = test_app();
    app.unsaved = true;
    app.request_action(Action::Start, &egui::Context::default());
    assert!(matches!(app.pending, Some(Action::Start)));
    assert!(!app.capture.capabilities().active);
}
#[test]
fn detail_snapshot_survives_session_replacement_until_close() {
    let mut app = test_app();
    app.selected = Some(10);
    app.drawer_open = true;
    app.refresh_detail_snapshot();
    assert_eq!(app.detail_snapshot.as_ref().unwrap().index, 10);
    app.load(source::sample(), "replacement".into());
    app.refresh_detail_snapshot();
    assert!(
        app.detail_snapshot.is_none(),
        "loading a new source clears the stale detail snapshot"
    );
}

#[test]
fn detail_snapshot_uses_on_demand_fields_after_live_spool() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let raw = source::sample().raw(0).unwrap();
    let batch = (0..26_000u64)
        .map(|i| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(i * 1_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw.clone(),
        })
        .collect();
    session.append_live(batch).unwrap();
    assert!(
        session.has_spooled_raw(),
        "fixture must exercise spooled frames"
    );
    app.session = session;
    app.selected = Some(0);
    app.drawer_open = true;
    app.detail_snapshot = None;
    app.refresh_detail_snapshot();
    let detail = app.detail_snapshot.as_ref().unwrap();
    assert_eq!(detail.raw.as_ref().unwrap(), &raw);
    assert!(!detail.fields.as_ref().unwrap().is_empty());
}
#[test]
fn following_uses_one_publication_and_preserves_both_current_spans() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut app = test_app();
    let source = SourceMetadata {
        backend: "coherent follow fixture".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    let data = source::sample().raw(0).unwrap();
    let observation = |timestamp_ticks| Observation {
        timestamp_ticks: Some(timestamp_ticks),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    let append = |app: &mut Analyzer, times: &[u64]| {
        let observations = times.iter().copied().map(observation).collect();
        app.commit_capture_batch(
            source::PreparedLiveBatch::plain(source.clone(), observations).unwrap(),
        );
    };
    session
        .append_live(
            [1_000_000, 41_000_000]
                .into_iter()
                .map(observation)
                .collect(),
        )
        .unwrap();
    app.load(session, "synthetic".into());
    app.view = (7.0, 23.0);
    app.overview_context = Some((0.0, 38.0));
    app.return_to_latest();
    let assert_anchor = |range: navigation::Range, end: f64, span: f64| {
        assert!(((range.1 - range.0) - span).abs() < 1e-9);
        assert!(((end - range.0) / span - 0.8).abs() < 1e-9);
    };
    let ranges = (app.view, app.overview_range());
    assert_anchor(ranges.0, 40.0, 16.0);
    assert_anchor(ranges.1, 40.0, 38.0);
    let detail_step = plot_ui::stable_grid(ranges.0, 64).step;
    append(&mut app, &[42_000_000, 43_000_000]);
    append(&mut app, &[45_000_000, 46_000_000]);
    assert_eq!(app.session.duration(), 45.0);
    assert!(app.capture_filter_dirty);
    assert_eq!(app.live_follow_endpoint(), Some(40.0));
    assert_eq!(app.overview_latest_endpoint(), Some(40.0));
    assert_eq!((app.view, app.overview_range()), ranges);
    let ctx = egui::Context::default();
    app.update_capture(&ctx);
    for step in 45..185 {
        append(&mut app, &[(step + 1) * 1_000_000 + 371]);
        app.update_capture(&ctx);
        let end = app.session.duration();
        assert_eq!(app.live_follow_endpoint(), Some(end));
        assert_eq!(app.overview_latest_endpoint(), Some(end));
        assert_anchor(app.view, end, 16.0);
        assert_anchor(app.overview_range(), end, 38.0);
        assert_eq!(plot_ui::stable_grid(app.view, 64).step, detail_step);
    }
    let ranges = (app.view, app.overview_range());
    append(&mut app, &[500_000, 103_001_000]);
    app.update_capture(&ctx);
    assert_eq!(app.session.time_bounds(0).unwrap().0, -0.5);
    assert_eq!(
        (app.view, app.overview_range()),
        ranges,
        "late arrivals cannot move the live edge"
    );

    app.follow_live = false;
    app.live_frame = None;
    append(&mut app, &[901_000_000]);
    app.update_capture(&ctx);
    assert_eq!(app.view, ranges.0);
    assert_eq!(app.live_follow_endpoint(), None);
    assert_eq!(app.overview_latest_endpoint(), Some(900.0));
    assert_eq!(app.overview_range(), (0.0, 900.0));
    app.return_to_latest();
    assert_anchor(app.view, 900.0, 16.0);
    assert_anchor(app.overview_range(), 900.0, 900.0);
    app.set_view_span(8.0, ZoomAnchor::CenterOrLive);
    append(&mut app, &[902_000_000]);
    app.update_capture(&ctx);
    assert_anchor(app.view, 901.0, 8.0);
    assert_anchor(app.overview_range(), 901.0, 900.0);
}

#[test]
fn startup_latest_paints_a_fixed_anchor_and_only_real_time_is_selectable() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let source = SourceMetadata {
        backend: "synthetic startup".into(),
        interface: None,
        clock: None,
    };
    let bytes = source::sample().raw(0).unwrap();
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(Session::new_live(source.clone()).unwrap(), "startup".into());
    app.follow_latest();
    let append = |app: &mut Analyzer, ticks| {
        app.commit_capture_batch(
            source::PreparedLiveBatch::plain(
                source.clone(),
                vec![Observation {
                    timestamp_ticks: ticks,
                    ticks_per_second: ticks.map(|_| 1_000_000),
                    timestamp_offset_seconds: ticks.map(|_| 0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: bytes.len() as u32,
                    data: bytes.clone(),
                }],
            )
            .unwrap(),
        );
    };

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
        .shapes
    };
    let plot_rect = |shapes: &[egui::epaint::ClippedShape]| {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.height() > 30.0 => {
                    Some(r.rect)
                }
                _ => None,
            })
            .max_by(|a, b| a.height().total_cmp(&b.height()))
            .expect("main plot")
    };
    let latest_x = |shapes: &[egui::epaint::ClippedShape], plot: Rect| {
        shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::LineSegment {
                points: [a, b],
                stroke,
            } if stroke.color == TEAL
                && a.x == b.x
                && a.y == plot.top() + 2.0
                && b.y == plot.bottom() - 2.0 =>
            {
                Some(a.x)
            }
            _ => None,
        })
    };
    append(&mut app, None);
    let empty = run(&mut app, vec![]);
    assert_eq!(app.live_follow_endpoint(), None);
    assert!(latest_x(&empty, plot_rect(&empty)).is_none());

    for (ticks, end) in [(5_000_000, 0.0), (5_250_000, 0.25), (13_000_000, 8.0)] {
        append(&mut app, Some(ticks));
        let shapes = run(&mut app, vec![]);
        let plot = plot_rect(&shapes);
        assert_eq!(app.live_follow_endpoint(), Some(end));
        assert_eq!(app.session.duration(), end);
        assert!((app.view.1 - app.view.0 - 30.0).abs() < 1e-9);
        let x = latest_x(&shapes, plot).expect("Latest marker");
        assert!((x - (plot.left() + 0.8 * plot.width())).abs() <= 1.0 / ctx.pixels_per_point());
        assert!(shapes.iter().all(|s| match &s.shape {
            egui::Shape::Text(t) => {
                let label = t.galley.text();
                !label.starts_with('-') || !label.ends_with(" s")
            }
            _ => true,
        }));
    }

    // The reordered frame has a legitimate timestamp before the origin. It
    // remains indexed and selectable, while the area before it is empty.
    append(&mut app, Some(4_500_000));
    let shapes = run(&mut app, vec![]);
    assert_eq!(app.session.time_bounds(0), Some((-0.5, 8.0)));
    assert_eq!(app.live_follow_endpoint(), Some(8.0));
    assert_eq!(
        app.session.time_indices(0, -0.5, 8.0).collect::<Vec<_>>(),
        [4, 1, 2]
    );
    assert!(app.filtered_contains(4));
    let plot = plot_rect(&shapes);
    let at = |fraction| egui::pos2(plot.left() + plot.width() * fraction, plot.center().y);
    let blank = at(0.15);
    let data = at(0.75);
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    run(
        &mut app,
        vec![egui::Event::PointerMoved(blank), button(blank, true)],
    );
    run(&mut app, vec![button(blank, false)]);
    run(&mut app, vec![button(blank, true)]);
    run(&mut app, vec![egui::Event::PointerMoved(data)]);
    run(&mut app, vec![button(data, false)]);
    assert_eq!(app.selected, None);
    assert_eq!(app.selection, None);
    assert!(app.follow_live);

    run(&mut app, vec![button(data, true)]);
    run(&mut app, vec![egui::Event::PointerMoved(blank)]);
    run(&mut app, vec![button(blank, false)]);
    let saved = app.view;
    assert!(!app.follow_live);
    let (snapshot, ids) = app.selection_snapshot().unwrap();
    assert_eq!(snapshot.range.0, -0.5);
    assert!((snapshot.range.1 - 6.5).abs() < 0.0001);
    assert_eq!(ids, [1, 2, 4]);
    app.focus_selection();
    assert_eq!(app.view, snapshot.range);
    app.previous_view();
    assert_eq!(app.view, saved);
    assert!(!app.follow_live);
    app.return_to_latest();
    append(&mut app, Some(29_000_000));
    run(&mut app, vec![]);
    assert_eq!(app.view, (0.0, 30.0));
}

#[test]
fn workspace_projects_clock_selection_and_keeps_manual_overview_until_return() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let origin = 1_699_488_567_123_456_789_u64;
    let bytes = source::sample().raw(0).unwrap();
    let observe = |ticks| Observation {
        timestamp_ticks: ticks,
        ticks_per_second: ticks.map(|_| 1_000_000_000),
        timestamp_offset_seconds: ticks.map(|_| 0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: bytes.len() as u32,
        data: bytes.clone(),
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "clock witness".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session.append_live(vec![observe(None)]).unwrap();
    session
        .append_live_evidenced(vec![
            attributed_test_frame(observe(Some(origin))),
            attributed_test_frame(observe(Some(origin + 8_000_000_000))),
        ])
        .unwrap();
    session
        .append_live(vec![observe(Some(origin + 4_000_000_000))])
        .unwrap();

    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "test".into());
    app.return_to_latest();
    app.prepare_outstanding = 1; // Exercise the live controls without a backend.
    app.selection = Some((2.0, 7.0));
    app.track_scope = TrackScope::App(packet_app_key(&app.session, 1));
    let view = app.view;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1200.0, 750.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let first = run(&mut app, vec![]);
    assert_eq!(app.clock_origin(), Some(origin as i128));
    assert_eq!(app.session.packet_timestamp_ns(0), None);
    assert_eq!(app.session.packet_timestamp_ns(1), Some(origin as i128));
    assert_eq!(app.indexed_catalog.as_ref().unwrap().keys.len(), 1);
    assert_eq!(
        app.session.time_indices(0, 0.0, 9.0).collect::<Vec<_>>(),
        [1, 3, 2]
    );
    assert_eq!(
        app.filtered_len(),
        0,
        "the unknown frame belongs only to the overall track"
    );
    let (overview, main) = first
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.height() <= 24.0 => {
                Some(r.rect)
            }
            _ => None,
        })
        .next()
        .zip(
            first
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.height() > 65.0 => {
                        Some(r.rect)
                    }
                    _ => None,
                })
                .next(),
        )
        .unwrap();
    let anchor = |output: &egui::FullOutput, rect: Rect| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::LineSegment {
                    points: [a, b],
                    stroke,
                } if stroke.color == TEAL
                    && a.x == b.x
                    && a.y == rect.top() + 2.0
                    && b.y == rect.bottom() - 2.0 =>
                {
                    Some(a.x)
                }
                _ => None,
            })
            .expect("latest in viewport")
    };
    for rect in [overview, main] {
        assert!((anchor(&first, rect) - (rect.left() + 0.8 * rect.width())).abs() <= 1.0);
    }
    let range = app.timeline_range(true);
    let overview_x =
        |t| overview.left() + ((t - range.0) / (range.1 - range.0)) as f32 * overview.width();
    assert!(
        first.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(band) if band.fill == with_alpha(TIME_SELECTION, 58)
            && band.rect.y_range() == overview.y_range()
            && (band.rect.left() - overview_x(2.0)).abs() < 0.01
            && (band.rect.right() - overview_x(7.0)).abs() < 0.01
        )),
        "selection from an application is visible in overview"
    );
    let first_visible_ns = capture_clock::relative_ns(Some(origin as i128), app.view.0).unwrap();
    let bin_aligned = ((first_visible_ns / 2_000_000_000) + 1) * 2_000_000_000;
    let expected_clock = capture_clock::format_local(Some(bin_aligned), 0, false).unwrap();
    assert!(
        first.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == expected_clock
        )),
        "the ruler labels actual capture epoch ticks"
    );

    let point = overview.center();
    run(
        &mut app,
        vec![egui::Event::PointerMoved(point), egui::Event::Zoom(1.25)],
    );
    let manual = app.overview_context.expect("manual overview context");
    assert_ne!(manual, range);
    assert_eq!(app.view, view);
    assert!(app.follow_live);
    assert_eq!(app.selection, Some((2.0, 7.0)));
    let latest = run(&mut app, vec![])
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(t) if t.galley.text() == "回到最新" => {
                Some(t.pos + t.galley.rect.center().to_vec2())
            }
            _ => None,
        })
        .expect("manual overview exposes return action");
    app.session
        .append_live(vec![observe(Some(origin + 8_250_000_000))])
        .unwrap();
    assert_eq!(app.timeline_range(true), manual);
    run(
        &mut app,
        timeline_pointer(latest, egui::PointerButton::Primary, true),
    );
    let output = run(
        &mut app,
        timeline_pointer(latest, egui::PointerButton::Primary, false),
    );
    assert!(app.follow_live && app.overview_context.is_none());
    assert!(((app.view.1 - app.view.0) - (view.1 - view.0)).abs() < 1e-9);
    let resumed = app.overview_range();
    assert!(((resumed.1 - resumed.0) - (manual.1 - manual.0)).abs() < 1e-9);
    assert_eq!(app.selection, None);
    assert!((anchor(&output, overview) - (overview.left() + 0.8 * overview.width())).abs() <= 1.0);
    assert!((anchor(&output, main) - (main.left() + 0.8 * main.width())).abs() <= 1.0);
}

#[test]
fn live_track_cache_advances_with_appended_packets_and_trims_departed() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = source::sample().raw(0).unwrap();
    let make = |seconds: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(seconds * 1_000_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: frame.len() as u32,
        data: frame.clone(),
    };
    session.append_live(vec![make(0), make(40)]).unwrap();
    app.load(session, "synthetic".into());
    app.live_window_seconds = 30.0;
    app.follow_latest();
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![1]
    );
    app.session.append_live(vec![make(45)]).unwrap();
    app.follow_latest();
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    app.session.append_live(vec![make(80)]).unwrap();
    app.follow_latest();
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![3]
    );
    // The old historical cache never saw the already-present packet at 80 s.
    app.follow_live = false;
    app.view = (0.0, 50.0);
    app.ensure_tracks();
    app.follow_latest();
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![3]
    );
}
#[test]
fn physical_pixel_bins_share_edges_and_preserve_density() {
    for ppp in [1.0_f32, 1.25, 1.5, 2.0, 3.0] {
        let left = 37.2;
        let width = 353.7;
        let bins = density_bins(width, ppp);
        assert!((1..=440).contains(&bins));
        for i in 0..bins {
            let a = pixel_edge(left + i as f32 * width / bins as f32, ppp);
            let b = pixel_edge(left + (i + 1) as f32 * width / bins as f32, ppp);
            assert!(b > a, "non-positive pixel width at scale {ppp}");
            assert!((a * ppp - (a * ppp).round()).abs() < 0.0001);
            if i + 1 < bins {
                assert_eq!(
                    b,
                    pixel_edge(left + (i + 1) as f32 * width / bins as f32, ppp)
                );
            }
        }
    }
    assert!(density_bins(600.0, 2.0) > density_bins(600.0, 1.0));
}
#[test]
fn bar_contour_and_fill_are_translucent_and_share_their_boundary() {
    let mut mesh = egui::epaint::Mesh::default();
    add_chart_band(
        &mut mesh,
        Rect::from_min_max(Pos2::new(2.0, 3.0), Pos2::new(8.0, 8.0)),
        BLUE,
        2.0,
    );
    assert_eq!(mesh.vertices.len(), 8);
    assert!(mesh.vertices.iter().all(|v| v.color.a() < 255));
    assert_eq!(
        mesh.vertices[..4]
            .iter()
            .map(|v| v.pos.y)
            .fold(f32::NEG_INFINITY, f32::max),
        mesh.vertices[4..]
            .iter()
            .map(|v| v.pos.y)
            .fold(f32::INFINITY, f32::min)
    );
}
#[test]
fn protocol_bars_and_packet_rows_share_colors() {
    for name in [
        "TCP", "UDP", "ARP", "ICMP", "ICMPv6", "DNS", "HTTP", "HTTPS", "TLS", "unknown",
    ] {
        assert_eq!(
            bucket_color(protocol_bucket(name)),
            protocol_color(name),
            "{name}"
        );
    }
}
#[test]
fn unfiltered_live_list_publishes_complete_view_in_time_order() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = source::sample().raw(0).unwrap();
    let observations = (0..600u64)
        .map(|t| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(t * 1000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: frame.len() as u32,
            data: frame.clone(),
        })
        .collect();
    session.append_live(observations).unwrap();
    app.load(session, "synthetic".into());
    app.follow_latest();
    app.rebuild_filter();
    assert_eq!(app.filtered_len(), 600);
    assert_eq!(app.filtered_page(0, 600), (0..600).collect::<Vec<_>>());
}
#[test]
fn ascii_and_field_ranges_match_hex_bytes() {
    assert_eq!(printable_ascii(b'A'), 'A');
    assert_eq!(printable_ascii(0), '.');
    assert_eq!(printable_ascii(0x7f), '.');
    assert!(!byte_in_field(1, Some((2, 3))));
    assert!(byte_in_field(2, Some((2, 3))));
    assert!(byte_in_field(4, Some((2, 3))));
    assert!(!byte_in_field(5, Some((2, 3))));
}
#[test]
fn track_scope_clears_range_and_closes_unrelated_frame_drawer() {
    let mut app = test_app();
    app.selection = Some((3.0, 5.0));
    app.selected = Some(0);
    app.drawer_open = true;
    add_address_test_track(
        &mut app,
        "192.0.2.2",
        "192.0.2.2",
        source::AddressDirection::Either,
    );
    app.set_scope(TrackScope::Custom(0));
    assert_eq!(app.selection, None);
    assert_eq!(app.selected, Some(0));
    assert!(!app.drawer_open);
    assert!(!app.filtered.is_empty());
    app.set_scope(TrackScope::Overall);
    assert!(!app.filtered.is_empty());
    assert_eq!(app.selection, None);
}
#[test]
fn pcapng_sections_are_never_mixed_in_matching_view() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    let mut session = source::open(&root).unwrap();
    assert_eq!(session.sections, vec![0, 1]);
    assert_eq!(matching_indices(&session, "", None, None), vec![0, 1, 2]);
    assert_eq!(
        matching_indices(&session, "", Some((0.0, 0.5)), None),
        vec![2]
    );
    assert!((session.duration() - 0.5).abs() < 1e-9);
    session.select_section(1);
    assert_eq!(matching_indices(&session, "", None, None), vec![3]);
    assert_eq!(session.duration(), 0.0);
}
#[test]
fn time_selection_filter_and_replay_share_original_packet_indices() {
    let session = source::sample();
    assert_eq!(
        matching_indices(&session, "udp", Some((1.0, 2.0)), None),
        (10..20).collect::<Vec<_>>()
    );
    assert_eq!(
        matching_indices(&session, "udp", Some((2.0, 1.0)), Some(1.3)),
        (10..=13).collect::<Vec<_>>()
    );
    assert!(matching_indices(&session, "nonexistent", None, None).is_empty());
}

#[cfg(target_os = "macos")]
fn pointer_capture_control(app: &mut Analyzer, ctx: &egui::Context, stop: bool) {
    let mut rects = (None, None);
    let mut frame = |app: &mut Analyzer, events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                rects = app.capture_action(ui, ctx);
            });
        });
        rects
    };
    let rects = frame(app, vec![]);
    let pos = if stop { rects.1 } else { rects.0 }
        .expect("capture button")
        .center();
    let event = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::default(),
    };
    frame(app, vec![egui::Event::PointerMoved(pos), event(true)]);
    frame(app, vec![egui::Event::PointerMoved(pos), event(false)]);
}

#[cfg(target_os = "macos")]
#[test]
fn pointer_start_without_interface_explains_how_to_proceed() {
    let mut app = test_app();
    app.capture.interface.clear();
    pointer_capture_control(&mut app, &egui::Context::default(), false);
    assert!(app.status.contains("请先选择网卡"), "{}", app.status);
    assert!(!app.capture.capabilities().active);
}

/// Explicit, opt-in real capture through egui pointer events.
/// Set PA_QA_PORT to an unused high UDP port; authorization is interactive.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "real lo0 capture; requires PA_QA_PORT and interactive authorization"]
fn live_ui_capture_save_reload_smoke() {
    use std::io::Write;
    use std::net::UdpSocket;
    use std::time::Duration;

    let port: u16 = std::env::var("PA_QA_PORT")
        .expect("set PA_QA_PORT explicitly")
        .parse()
        .expect("PA_QA_PORT must be a valid UDP port");
    assert!(port >= 1024, "PA_QA_PORT must be an unprivileged port");
    let receiver = UdpSocket::bind(("127.0.0.1", port)).expect("QA port must be unused");
    receiver.set_nonblocking(true).unwrap();
    let sender = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let marker = format!("pa-live-qa-{}-{port}", std::process::id());
    let output = std::env::var_os("PA_QA_OUTPUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("{marker}.pcapng")));
    assert!(!output.exists(), "QA output must not already exist");

    let mut app = test_app();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    app.capture.refresh().expect("enumerate capture interfaces");
    assert!(app.capture.interfaces.iter().any(|i| i == "lo0"));
    app.capture.interface = "lo0".into();
    app.capture.filter = format!("port {port}");
    app.capture.process_capture = true;
    app.unsaved = false;
    pointer_capture_control(&mut app, &ctx, false);
    assert!(
        app.capture.capabilities().active,
        "start failed: {}",
        app.status
    );

    let deadline = Instant::now() + Duration::from_secs(90);
    let mut ready = false;
    while Instant::now() < deadline && app.capture.capabilities().active {
        app.update_capture(&ctx);
        if app.status.starts_with("采集中 |") {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    if ready {
        println!("PA_QA_READY port={port} pid={}", std::process::id());
        std::io::stdout().flush().unwrap();
        for _ in 0..8 {
            sender
                .send_to(marker.as_bytes(), ("127.0.0.1", port))
                .unwrap();
            let mut buf = [0u8; 512];
            let _ = receiver.recv_from(&mut buf);
            app.update_capture(&ctx);
            std::thread::sleep(Duration::from_millis(80));
        }
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until && app.capture.capabilities().active {
            app.update_capture(&ctx);
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    // This also interrupts a pending sudo authentication after the deadline.
    if app.capture.capabilities().active {
        pointer_capture_control(&mut app, &ctx, true);
    }
    let stop_deadline = Instant::now() + Duration::from_secs(8);
    while app.capture.capabilities().active && Instant::now() < stop_deadline {
        app.update_capture(&ctx);
        std::thread::sleep(Duration::from_millis(40));
    }
    wait_for_preparation(&mut app);
    assert!(
        !app.capture.capabilities().active,
        "stop timed out: {}",
        app.status
    );
    assert!(ready, "capture never became ready: {}", app.status);
    assert!(
        app.capture_session_started,
        "no capture data: {}",
        app.status
    );
    assert!(
        app.status.contains("可以保存原始记录"),
        "recording incomplete: {}",
        app.status
    );

    let expected_pid = std::process::id() as i32;
    let matching = |session: &Session| {
        (0..session.packets.len())
            .filter(|&i| {
                let payload_matches = session
                    .raw(i)
                    .is_ok_and(|bytes| bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
                let pid_matches = session.attribution(i).is_some_and(|a| {
                    a.process.and_then(|p| p.pid) == Some(expected_pid)
                        || a.effective_process.and_then(|p| p.pid) == Some(expected_pid)
                });
                payload_matches && pid_matches
            })
            .count()
    };
    let live_matches = matching(&app.session);
    assert!(live_matches > 0, "no own UDP frame with recorded PID");
    app.session
        .save_new(&output)
        .expect("save exact original recording");
    let reopened = source::open(&output).expect("reopen saved capture");
    app.load(reopened, "QA reopened".into());
    let reopened_matches = matching(&app.session);
    assert!(
        reopened_matches >= live_matches,
        "own frames/PID lost on reopen"
    );
    println!(
        "PA_QA_RESULT output={} live_matches={live_matches} reopened_matches={reopened_matches}",
        output.display()
    );
}

/// Explicit opt-in cancellation check: never supplies a credential.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "real lo0 authorization prompt; requires PA_QA_PORT and interactive terminal"]
fn capture_cancel_before_auth() {
    use std::net::UdpSocket;
    use std::time::Duration;

    let port: u16 = std::env::var("PA_QA_PORT")
        .expect("set PA_QA_PORT explicitly")
        .parse()
        .expect("PA_QA_PORT must be a valid UDP port");
    assert!(port >= 1024, "PA_QA_PORT must be an unprivileged port");
    let _socket = UdpSocket::bind(("127.0.0.1", port)).expect("QA port must be unused");
    let mut app = test_app();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    app.capture.refresh().expect("enumerate capture interfaces");
    assert!(app.capture.interfaces.iter().any(|i| i == "lo0"));
    app.capture.interface = "lo0".into();
    app.capture.filter = format!("port {port}");
    app.capture.process_capture = true;
    app.unsaved = false;
    let old_count = app.session.packets.len();
    assert!(old_count > 0, "preflight requires an existing session");
    let old_first = app.session.raw(0).unwrap();
    let old_generation = app.session_generation;

    app.request_action(Action::Start, &ctx);
    assert!(
        app.capture.capabilities().active,
        "start failed: {}",
        app.status
    );
    let pre_cancel = Instant::now() + Duration::from_millis(800);
    while Instant::now() < pre_cancel && app.capture.capabilities().active {
        app.update_capture(&ctx);
        std::thread::sleep(Duration::from_millis(40));
    }
    let waiting = app.capture.capabilities().active && app.status.starts_with("等待授权或采集启动");
    // Always stop before asserting: the test must not leave a pending prompt.
    if app.capture.capabilities().active {
        app.capture.stop();
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    while app.capture.capabilities().active && Instant::now() < deadline {
        app.update_capture(&ctx);
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        !app.capture.capabilities().active,
        "cancel timed out: {}",
        app.status
    );
    assert!(
        waiting,
        "did not remain pending before cancel: {}",
        app.status
    );
    assert!(
        app.status.contains("已取消授权或采集启动"),
        "unexpected status: {}",
        app.status
    );
    assert!(
        app.status.contains("显示和保存的仍是原有数据"),
        "unexpected status: {}",
        app.status
    );
    assert!(!app.capture_session_started);
    assert_eq!(app.session_generation, old_generation);
    assert_eq!(app.session.packets.len(), old_count);
    assert_eq!(app.session.raw(0).unwrap(), old_first);
    println!(
        "PA_QA_CANCELLED old_packets={old_count} status={}",
        app.status
    );
}

#[test]
fn replay_selection_limits_start_seek_and_advance() {
    let mut app = test_app();
    app.selection = Some((3.0, 5.0));
    app.replay_active = false;
    app.replay_start();
    assert_eq!(app.playhead, 3.0);
    assert!(app.playing);
    app.replay_active = true;
    app.replay_advance(10.0);
    assert!((app.playhead - 3.25).abs() < 1e-9, "dt is clamped to 0.25s");
    for _ in 0..8 {
        app.replay_advance(0.25);
    }
    assert_eq!(app.playhead, 5.0);
    assert!(!app.playing);
    assert!(app
        .filtered
        .iter()
        .all(|&id| app.session.packets[id].time < 5.0));
    app.replay_seek(99.0);
    assert_eq!(app.playhead, 5.0);
    app.replay_start();
    assert_eq!(app.playhead, 3.0);
    app.replay_seek(-1.0);
    assert_eq!(app.playhead, 3.0);
}

#[test]
fn replay_step_orders_duplicates_and_respects_exclusive_end() {
    let mut app = test_app();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    app.session = source::open(&path).unwrap();
    app.view = (0.0, 0.5);
    app.selection = Some((0.0, 0.5));
    app.track_scope = TrackScope::Overall;
    test_text_filter(&mut app, "");
    app.replay_seek(0.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(2));
    app.replay_step(true);
    assert_eq!(
        app.replay_cursor.map(|x| x.1),
        Some(2),
        "right endpoint is excluded"
    );
    app.selection = None;
    app.replay_seek(0.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(2));
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(0));
    assert!(app.filtered.contains(&0) && !app.filtered.contains(&1));
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(1));
    assert!(app.filtered.contains(&0) && app.filtered.contains(&1));
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(0));
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(2));
}

#[test]
fn replay_full_session_and_query_scoped_stepping() {
    let mut app = test_app();
    app.selection = None;
    test_text_filter(&mut app, "udp");
    app.replay_active = false;
    app.replay_start();
    assert_eq!(app.playhead, 0.0);
    app.replay_active = true;
    app.replay_step(true);
    let id = app.replay_cursor.unwrap().1;
    assert_eq!(app.session.packets[id].protocol, "UDP");
    assert!(!app.playing);
    app.replay_advance(100.0);
    assert!((app.playhead - 0.25).abs() < 1e-9, "dt is clamped to 0.25s");
    for _ in 0..100 {
        app.replay_advance(0.25);
    }
    assert_eq!(app.playhead, app.session.duration());
}

#[test]
fn replay_full_session_steps_application_and_address_scopes() {
    let mut app = test_app();
    app.selection = None;
    app.view = (0.0, 17.9);
    app.track_scope = TrackScope::App(None);
    app.replay_seek(17.9);
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(179));
    add_address_test_track(
        &mut app,
        "192.0.2.1",
        "192.0.2.1",
        source::AddressDirection::Source,
    );
    app.track_scope = TrackScope::Custom(0);
    app.replay_seek(17.9);
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(179));
}

#[test]
fn replay_list_pages_complete_selected_and_visible_prefixes() {
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation, ObservedFrame, SourceMetadata,
    };

    let udp = source::sample().raw(0).unwrap();
    let mut other_address = udp.clone();
    other_address[29] = 3;
    let mut icmp = udp.clone();
    icmp[23] = 1;
    icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let process = ProcessIdentity {
        pid: Some(101),
        name: Some("sender".into()),
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live_evidenced(
            (0..1440)
                .map(|id| {
                    let data = match id % 4 {
                        0 | 1 => &udp,
                        2 => &other_address,
                        _ => &icmp,
                    };
                    ObservedFrame {
                        observation: Observation {
                            timestamp_ticks: Some(id / 4),
                            ticks_per_second: Some(1),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len: data.len() as u32,
                            data: data.clone(),
                        },
                        attribution: (id % 4 < 2).then(|| ProcessAttribution {
                            process: Some(process.clone()),
                            effective_process: Some(process.clone()),
                        }),
                        direction: None,
                    }
                })
                .collect(),
        )
        .unwrap();

    let mut app = test_app();
    app.load(session, String::new());
    add_address_test_track(
        &mut app,
        "192.0.2.1",
        "192.0.2.1",
        source::AddressDirection::Source,
    );
    let process = packet_app_key(&app.session, 0).expect("attributed synthetic frame");
    assert!(packet_app_key(&app.session, 2).is_none());
    let scopes = [
        (TrackScope::Overall, &[0, 1, 2, 3][..]),
        (TrackScope::App(Some(process)), &[0, 1][..]),
        (TrackScope::Custom(0), &[0, 1, 3][..]),
    ];

    for (scope, residues) in scopes {
        app.set_scope(scope);
        app.selection = Some((10.0, 310.0));
        app.replay_seek(280.0);
        app.replay_step(true);
        assert_eq!(app.replay_cursor, Some((280.0, 1120)));
        let expected = (40..=1120)
            .filter(|id| residues.contains(&(id % 4)))
            .collect::<Vec<_>>();
        assert!(app.indexed_filter.is_some() && app.filtered.is_empty());
        assert_eq!(app.filtered_len(), expected.len());
        assert_eq!(
            app.filtered_page(expected.len() - 4, 10),
            expected[expected.len() - 4..]
        );
        assert!(app.filtered_contains(1120));
        assert!(!app.filtered_contains(1121));

        app.replay_step(true);
        assert_eq!(app.replay_cursor, Some((280.0, 1121)));
        assert_eq!(app.filtered_len(), expected.len() + 1);
        assert!(app.filtered_contains(1121));
        app.replay_step(false);
        assert_eq!(app.replay_cursor, Some((280.0, 1120)));
        assert_eq!(app.filtered_len(), expected.len());
        app.replay_seek(310.0);
        assert_eq!(app.filtered_len(), 300 * residues.len());
        assert!(!app.filtered_contains(1240));
        assert!(app.filtered_page(300 * residues.len(), 10).is_empty());

        app.selection = None;
        app.view = (20.0, 330.0);
        app.replay_seek(280.0);
        app.replay_step(true);
        let expected = (80..=1120)
            .filter(|id| residues.contains(&(id % 4)))
            .collect::<Vec<_>>();
        assert_eq!(app.filtered_len(), expected.len());
        assert_eq!(app.filtered_page(0, expected.len()), expected);
    }

    app.selection = Some((10.0, 310.0));
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    app.replay_seek(280.0);
    assert!(
        app.indexed_filter.is_some() && app.filtered.is_empty(),
        "address/protocol intersection publishes a paged replay prefix"
    );
    let expected = (40..1124).filter(|id| id % 4 < 2).collect::<Vec<_>>();
    assert_eq!(app.filtered_page(0, expected.len() + 5), expected);
    app.set_scope(TrackScope::Overall);
    app.selection = Some((10.0, 310.0));
    app.rebuild_filter();
    assert!(
        app.indexed_filter.is_some(),
        "overall UDP uses the protocol index"
    );
    let count = app.filtered_len();
    assert_eq!(count, 271 * 3);
    assert_eq!(app.filtered_page(count - 4, 10), [1118, 1120, 1121, 1122]);
    assert!(app.filtered_contains(1122));
    assert!(!app.filtered_contains(1123));

    app.set_scope(TrackScope::Custom(0));
    app.selection = Some((10.0, 310.0));
    test_text_filter(&mut app, " UDP IF 0 LINK 1 ");
    app.rebuild_filter();
    let before = app.filtered_page(0, usize::MAX);
    assert_eq!(
        before,
        (40..1124).filter(|id| id % 4 < 2).collect::<Vec<_>>()
    );
    let appended = app.session.packets.len();
    app.session
        .append_live(
            [
                (Some(10), &udp),
                (Some(280), &udp),
                (Some(10), &other_address),
                (None, &udp),
            ]
            .into_iter()
            .map(|(timestamp_ticks, bytes)| Observation {
                timestamp_ticks,
                ticks_per_second: timestamp_ticks.map(|_| 1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            })
            .collect(),
        )
        .unwrap();
    assert!(app.packet_query_pending());
    assert!(app.selection_snapshot().is_err());
    assert!(!app.filtered_contains(appended));
    settle_test_query(&mut app);
    app.rebuild_filter();
    assert_eq!(app.filtered_len(), before.len() + 2);
    assert_eq!(app.filtered_page(0, 4), [40, 41, appended, 44]);
    assert!(app.filtered_contains(appended));
    assert!(app.filtered_contains(appended + 1));
    assert!(!app.filtered_contains(appended + 2));
    assert!(!app.filtered_contains(appended + 3));
    app.replay_step(false);
    assert_eq!(app.replay_cursor, Some((280.0, appended + 1)));
    app.replay_step(false);
    assert_eq!(app.replay_cursor, Some((280.0, 1121)));
    assert!(!app.filtered_contains(appended + 1));

    test_protocol_filter(
        &mut app,
        FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoRequest),
    );
    test_text_filter(&mut app, "ICMP IF 0");
    app.replay_seek(270.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor, Some((270.0, 1083)));
    assert_eq!(app.filtered_len(), 261);
    assert!(app.filtered_contains(1083));
    assert!(!app.filtered_contains(1081));

    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let primary = egui::PointerButton::Primary;
    let point = |fraction| egui::pos2(chart.left() + chart.width() * fraction, chart.top() - 8.0);
    let anchor = point(0.50);
    let current = point(0.70);
    render_main_timeline(&mut app, &ctx, timeline_pointer(anchor, primary, true));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(current)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(current, primary, false));
    let expected = (10..310)
        .filter(|&t| t as f64 <= app.playhead)
        .map(|t| t * 4 + 3)
        .collect::<Vec<_>>();
    assert_eq!(app.replay_cursor, None);
    assert_eq!(app.filtered_page(0, usize::MAX), expected);
    assert_eq!(app.filtered_len(), expected.len());
}

#[test]
fn replay_follow_toggles_and_pauses_only_on_list_interaction() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    app.replay_active = true;
    app.playhead = app.session.duration();
    app.rebuild_filter();
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 460.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let click = |app: &mut Analyzer, pos| {
        render(
            app,
            timeline_pointer(pos, egui::PointerButton::Primary, true),
        );
        render(
            app,
            timeline_pointer(pos, egui::PointerButton::Primary, false),
        )
    };
    let start = render(&mut app, vec![]);
    let pause = visible_text(&start, |s| s == "暂停跟随").unwrap().center();
    click(&mut app, pause);
    assert!(!app.playback_list_follow);
    app.replay_start();
    assert!(
        !app.playback_list_follow,
        "resuming playback preserves the explicit follow setting"
    );
    let resume = visible_text(&render(&mut app, vec![]), |s| s == "恢复跟随")
        .unwrap()
        .center();
    click(&mut app, resume);
    assert!(app.playback_list_follow);
    let list = app.live_list_motion.list_rect.unwrap();
    let blank = list.center();
    render(
        &mut app,
        timeline_pointer(blank, egui::PointerButton::Primary, true),
    );
    assert!(
        app.playback_list_follow,
        "a pointer press alone must leave follow enabled"
    );
    render(
        &mut app,
        timeline_pointer(Pos2::new(2.0, 2.0), egui::PointerButton::Primary, false),
    );
    let paused = render(
        &mut app,
        vec![
            egui::Event::PointerMoved(blank),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, 30.0),
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    assert!(!app.playback_list_follow);
    let resume = visible_text(&render(&mut app, vec![]), |s| s == "恢复跟随")
        .or_else(|| visible_text(&paused, |s| s == "恢复跟随"))
        .unwrap()
        .center();
    click(&mut app, resume);
    assert!(app.playback_list_follow);
    assert!(app.step_packet_selection(&egui::Context::default(), -1));
    assert!(!app.playback_list_follow);
}

#[test]
fn replay_list_restores_live_newest_first_scroll_position() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let packet = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            (0..1200)
                .map(|id| Observation {
                    timestamp_ticks: Some(id),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: packet.len() as u32,
                    data: packet.clone(),
                })
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.selection = Some((10.0, 100.0));
    app.selected = Some(2);
    app.drawer_open = true;
    app.rebuild_filter();
    settle_test_query(&mut app);

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(274.0, 460.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let visible_frame_labels = |output: &egui::FullOutput| {
        output
            .shapes
            .iter()
            .filter_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                let label = text.galley.text();
                if !label.starts_with('#') {
                    return None;
                }
                let rect = text
                    .galley
                    .rect
                    .translate(text.pos.to_vec2())
                    .intersect(shape.clip_rect);
                rect.is_positive().then(|| label.to_owned())
            })
            .collect::<Vec<_>>()
    };

    let first_output = render(&mut app, Vec::new());
    let first_live = visible_frame_labels(&first_output);
    assert!(first_live.iter().any(|label| label == "#100"));
    let live_scroll_id = ctx.data(|data| {
        data.get_temp::<(bool, egui::Id)>(egui::Id::new("test-packet-list-scroll-id"))
            .filter(|(replay, _)| !replay)
            .map(|(_, id)| id)
            .expect("the live packet-list ScrollArea is mounted")
    });
    let mut live_scroll = egui::scroll_area::State::default();
    live_scroll.offset.y = 720.0;
    live_scroll.store(&ctx, live_scroll_id);
    let mut browse_output = render(&mut app, Vec::new());
    for _ in 0..5 {
        browse_output = render(&mut app, Vec::new());
    }
    let browse_live = visible_frame_labels(&browse_output);
    assert!(
        !browse_live.iter().any(|label| label == "#100"),
        "the seeded live offset should move the newest row out of view: {browse_live:?}"
    );
    assert!(
        egui::scroll_area::State::load(&ctx, live_scroll_id)
            .is_some_and(|state| state.offset.y > 0.0),
        "the live browse position is persisted"
    );

    app.replay_seek(100.0);
    app.playback_list_follow = true;
    settle_test_query(&mut app);
    assert_eq!(app.filtered_len(), 90);
    let mut replay_output = render(&mut app, Vec::new());
    for _ in 0..20 {
        replay_output = render(&mut app, Vec::new());
    }
    let replay_labels = visible_frame_labels(&replay_output);
    let (replay_mode, replay_scroll_id) = ctx
        .data(|data| data.get_temp::<(bool, egui::Id)>(egui::Id::new("test-packet-list-scroll-id")))
        .expect("the replay packet-list ScrollArea is mounted");
    assert!(replay_mode);
    let replay_offset =
        egui::scroll_area::State::load(&ctx, replay_scroll_id).map(|state| state.offset.y);
    assert!(
        replay_labels.iter().any(|label| label == "#100"),
        "replay-follow should show the current last frame; visible={replay_labels:?}, count={}, page={:?}, offset={replay_offset:?}",
        app.filtered_len(),
        app.filtered_page(80, 10)
    );
    assert!(
        replay_offset.is_some_and(|offset| offset > 0.0),
        "replay-follow reaches a nonzero offset at the current playhead"
    );
    assert!(app.replay_active);
    app.dismiss_timeline_replay();
    let returned_live = visible_frame_labels(&render(&mut app, Vec::new()));

    assert_eq!(
        returned_live, browse_live,
        "restore the user's live browse position"
    );
    assert_eq!(app.selection, Some((10.0, 100.0)));
    assert_eq!(app.selected, Some(2));
    assert!(app.drawer_open, "replay exit must leave the Inspector open");
}

#[test]
fn filtered_replay_save_stays_a_whole_recording() {
    let mut app = test_app();
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let original = std::fs::read(&path).unwrap();
    app.load(source::open(&path).unwrap(), String::new());
    let end = app.session.duration();
    app.selection = Some((0.0, end));
    test_text_filter(&mut app, "UDP");
    app.replay_seek(end);
    let recording_count = app.session.packets.len();
    assert!(app.filtered_len() < recording_count);
    let target = std::env::temp_dir().join(format!(
        "pa-filtered-replay-whole-save-{}.pcap",
        std::process::id()
    ));
    app.session.save_new(&target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), original);
    assert_eq!(
        source::open(&target).unwrap().packets.len(),
        recording_count
    );
    std::fs::remove_file(target).unwrap();
}

#[test]
fn indexed_pages_preserve_published_replay_order_across_live_appends() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let raw = source::sample().raw(0).unwrap();
    let packet = |time: u64| Observation {
        timestamp_ticks: Some(10_000 + time),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: raw.len() as u32,
        data: raw.clone(),
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "published page test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live((0..1200).map(packet).collect())
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.selection = Some((100.0, 1100.0));
    app.replay_seek(900.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor, Some((900.0, 900)));
    assert!(app.indexed_filter.is_some());
    let published = (100..=900).collect::<Vec<_>>();
    assert_eq!(app.filtered_page(0, usize::MAX), published);
    assert!(app.filtered_page(usize::MAX, 1).is_empty());

    app.session.append_live(vec![packet(1300)]).unwrap();
    assert_eq!(app.filtered_page(790, 30), published[790..]);

    // A newly arrived frame sorts into the middle of an old page. A frame
    // at the replay cursor's timestamp remains beyond that cursor.
    app.session
        .append_live(vec![packet(200), packet(900)])
        .unwrap();
    assert_eq!(app.filtered_page(99, 4), [199, 200, 201, 202]);
    assert_eq!(app.filtered_page(790, 30), published[790..]);
    assert!(!app.filtered_contains(1201));
    assert!(!app.filtered_contains(1202));
    app.rebuild_filter();
    assert_eq!(app.filtered_page(99, 4), [199, 200, 1201, 201]);
    assert!(!app.filtered_contains(1202));
    app.replay_step(true);
    assert_eq!(app.replay_cursor, Some((900.0, 1202)));
    assert_eq!(app.filtered_page(app.filtered_len() - 2, 2), [900, 1202]);
}

#[test]
fn selection_export_freezes_latest_scoped_replay_before_file_choice() {
    use protocol_analyzer_core::Capture;

    let mut bytes = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    let mut frame = source::sample().raw(0).unwrap();
    for id in 0..1400u32 {
        // Pairwise-reversed time groups. Each group still includes ties and
        // unique original bytes to check both selection and capture order.
        let seconds = (id / 4) ^ 1;
        frame[29] = if id % 4 == 3 { 3 } else { 1 };
        frame[34..36].copy_from_slice(&(1024 + id as u16).to_be_bytes());
        bytes.extend_from_slice(&seconds.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&frame);
    }
    let original = Capture::from_bytes(bytes.clone()).unwrap();
    let mut app = test_app();
    app.load(
        source::from_capture(Capture::from_bytes(bytes).unwrap()),
        String::new(),
    );
    add_address_test_track(
        &mut app,
        "192.0.2.1 · 源",
        "192.0.2.1",
        source::AddressDirection::Source,
    );
    app.view = (19.0, 20.0);
    app.selection = Some((305.0, 10.0));
    app.rebuild_filter();
    // Deliberately do not refresh the published list after changing the scope
    // and filter. The click must submit these values and the current tie.
    app.track_scope = TrackScope::Custom(0);
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    test_text_filter(&mut app, " UDP IF 0 ");
    app.replay_active = true;
    app.playhead = 280.0;
    let stop_id = 4 * (280 ^ 1) + 1;
    app.replay_cursor = Some((280.0, stop_id));
    let request = app.prepare_selection_export().unwrap();
    let selected = &request.selection;
    let start = capture_clock::format_local(Some(10_000_000_000), 9, true).unwrap();
    let end = capture_clock::format_local(Some(305_000_000_000), 9, false).unwrap();
    assert_eq!(selected.range_label(), format!("段 0 · [{start}, {end})"));
    assert_eq!(selected.track, "192.0.2.1 · 源");
    assert_eq!(
        selected.filters.conditions(),
        app.packet_filters.conditions()
    );
    let time = capture_clock::format_local(Some(280_000_000_000), 9, true).unwrap();
    assert_eq!(
        selected.replay_label(195_000),
        Some(format!(
            "回放截止 · {time}，含原记录 #{}",
            195_001 + stop_id
        ))
    );
    let expected: Vec<_> = (0..1400usize)
        .filter(|&id| {
            let seconds = (id / 4) ^ 1;
            id % 4 != 3 && (10..=280).contains(&seconds) && (seconds < 280 || id <= stop_id)
        })
        .collect();
    let mut actual = app.filtered_page(0, app.filtered_len());
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert!(actual.len() > 500);
    assert_eq!(selected.count, actual.len());
    assert!(!actual.contains(&(stop_id + 1)));

    // A different text rule in a thin window takes the cold local path.
    // Export still uses original arrival order and the same replay tie.
    app.selection = Some((278.0, 281.0));
    test_text_filter(&mut app, "UDP");
    let thin = app.prepare_selection_export().unwrap();
    let thin_ids: Vec<_> = expected
        .iter()
        .copied()
        .filter(|&id| {
            let seconds = (id / 4) ^ 1;
            seconds >= 278
        })
        .collect();
    let mut thin_time_order = thin_ids.clone();
    thin_time_order.sort_by_key(|&id| ((id / 4) ^ 1, id));
    assert_eq!(app.filtered_page(0, usize::MAX), thin_time_order);
    assert_eq!(thin.selection.count, thin_ids.len());
    let thin_output = std::env::temp_dir().join(format!(
        "pa-desktop-thin-selection-{}.pcap",
        std::process::id()
    ));
    thin.source.write_new(&thin_output).unwrap();
    let reopened = Capture::open(&thin_output).unwrap();
    std::fs::remove_file(thin_output).unwrap();
    assert_eq!(reopened.packets.len(), thin_ids.len());
    for (written, id) in reopened.packets.iter().zip(thin_ids) {
        assert_eq!(
            written.timestamp_ticks,
            original.packets[id].timestamp_ticks
        );
        assert_eq!(written.data, original.packets[id].data);
    }

    // The destination is supplied after replacing the active session and
    // editing the query, as if they changed after the snapshot was made.
    app.load(source::sample(), String::new());
    test_text_filter(&mut app, "unrelated");
    app.unsaved = true;
    let output =
        std::env::temp_dir().join(format!("pa-desktop-selection-{}.pcap", std::process::id()));
    app.start_selection_export(request, output.clone(), &egui::Context::default());
    let status = app
        .selection_export_rx
        .take()
        .unwrap()
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert!(
        status.starts_with(&format!("已导出 {} 条", expected.len())),
        "{status}"
    );
    assert!(app.unsaved);
    let reopened = Capture::open(&output).unwrap();
    assert_eq!(reopened.packets.len(), expected.len());
    for (written, id) in reopened.packets.iter().zip(expected) {
        let wanted = &original.packets[id];
        assert_eq!(written.timestamp_ticks, wanted.timestamp_ticks);
        assert_eq!(written.ticks_per_second, wanted.ticks_per_second);
        assert_eq!(written.linktype, wanted.linktype);
        assert_eq!(written.original_len, wanted.original_len);
        assert_eq!(written.data, wanted.data);
    }

    app.selection = Some((0.0, 1.0));
    test_text_filter(&mut app, "");
    let request = app.prepare_selection_export().unwrap();
    app.start_selection_export(request, output.clone(), &egui::Context::default());
    assert!(app.selection_export_rx.is_none());
    assert!(app
        .file_issue
        .as_ref()
        .unwrap()
        .guidance
        .as_deref()
        .unwrap()
        .contains("目标已存在"));
    assert_eq!(
        Capture::open(&output).unwrap().packets.len(),
        reopened.packets.len()
    );
    std::fs::remove_file(output).unwrap();
}

#[test]
fn selection_export_button_confirms_scope_and_reports_blocked_queries() {
    let mut app = test_app();
    app.selection = None;
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("框选"));
    app.selection = Some((0.0, 0.5));
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    test_text_filter(&mut app, " UDP IF 0 ");
    app.rebuild_filter();
    app.pending_frame_query = Some(app.frame_query(PageScope::Overall));
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("筛选中"));
    app.pending_frame_query = None;
    app.drag_handle = Some(true);
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("拖动"));
    app.drag_handle = None;
    app.prepare_outstanding = 1;
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("采集"));
    app.prepare_outstanding = 0;

    let ctx = timeline_test_context();
    let draw = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(400.0, 500.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
                app.show_selection_export(ctx);
            },
        )
    };
    let output = draw(&mut app, vec![]);
    let position = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "导出选区…" => {
                Some(text.pos + text.galley.rect.center().to_vec2())
            }
            _ => None,
        })
        .expect("selection export button");
    let primary = egui::PointerButton::Primary;
    draw(&mut app, timeline_pointer(position, primary, true));
    draw(&mut app, timeline_pointer(position, primary, false));
    assert_eq!(
        app.pending_selection_export
            .as_ref()
            .expect("selection confirmation")
            .selection
            .count,
        5
    );
    let output = draw(&mut app, vec![]);
    let range_label = app
        .pending_selection_export
        .as_ref()
        .unwrap()
        .selection
        .range_label();
    for wanted in [
        "5 条报文 · PCAP",
        range_label.as_str(),
        "总体",
        "列表筛选 · 协议 等于 UDP 且 内容 包含 udp if 0",
    ] {
        assert!(
            output.shapes.iter().any(|shape| matches!(
                &shape.shape, egui::Shape::Text(text) if text.galley.text() == wanted
            )),
            "{wanted}"
        );
    }
    assert!(app.selection_export_rx.is_none());
    app.pending_selection_export = None;
    test_text_filter(&mut app, "unmatched");
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("没有"));

    app.session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("另存完整抓包"));
}

#[test]
fn selection_export_reopens_only_the_chosen_pcapng_clock_domain() {
    use protocol_analyzer_core::Capture;

    let bytes = include_bytes!("../../../fixtures/timeline_edge_cases.pcapng");
    let mut app = test_app();
    app.load(
        source::from_capture(Capture::from_bytes(bytes.to_vec()).unwrap()),
        String::new(),
    );
    app.selection = Some((0.0, 0.5));
    let first = app.prepare_selection_export().unwrap();
    app.session.select_section(1);
    let second = app.prepare_selection_export().unwrap();
    let original = Capture::from_bytes(bytes.to_vec()).unwrap();
    for (export, id) in [(first, 2), (second, 3)] {
        assert_eq!(export.selection.count, 1);
        assert_eq!(export.source.extension(), "pcapng");
        let output = std::env::temp_dir().join(format!(
            "pa-desktop-selection-ng-{}-{id}.pcapng",
            std::process::id()
        ));
        export.source.write_new(&output).unwrap();
        let reopened = Capture::open(&output).unwrap();
        std::fs::remove_file(output).unwrap();
        assert_eq!(reopened.packets.len(), 1);
        let written = &reopened.packets[0];
        let wanted = &original.packets[id];
        assert_eq!(written.section, wanted.section);
        assert_eq!(written.interface_id, wanted.interface_id);
        assert_eq!(written.timestamp_ticks, wanted.timestamp_ticks);
        assert_eq!(written.ticks_per_second, wanted.ticks_per_second);
        assert_eq!(written.linktype, wanted.linktype);
        assert_eq!(written.original_len, wanted.original_len);
        assert_eq!(written.data, wanted.data);
    }
}

#[test]
fn replay_controls_fit_narrow_workspace() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.replay_active = true;
    app.replay_cursor = Some((3.0, 30));
    let render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(460.0, 200.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.replay_controls(ui));
            },
        )
    };
    let label = |out: &egui::FullOutput, wanted: &str| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted && !text.galley.elided => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    (shape.clip_rect.expand(0.5).contains_rect(bounds)
                        && bounds.right() <= 460.0
                        && bounds.bottom() <= 200.0)
                        .then_some(bounds)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("replay control {wanted} must fit"))
    };
    let first_clock = app.clock_span((app.playhead, app.replay_bounds().1), 3, false, " / ");
    let first = render(&mut app);
    label(&first, &first_clock);
    let start = label(&first, "从头");
    let exit = label(&first, "退出回放");
    label(&first, "#31");
    app.replay_cursor = Some((3.0, 999_999));
    app.playhead += 0.1;
    let later_clock = app.clock_span((app.playhead, app.replay_bounds().1), 3, false, " / ");
    let later = render(&mut app);
    label(&later, &later_clock);
    assert_eq!(label(&later, "从头"), start);
    assert_eq!(label(&later, "退出回放"), exit);
    label(&later, "#1000000");
}

#[test]
fn scoped_track_cache_distinguishes_unrelated_appends_totals_and_late_points() {
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation, ObservedFrame, SourceMetadata,
    };
    use source::{session_worker::PageScope, AddressDirection};
    let udp = source::sample().raw(0).unwrap();
    let mut icmp = udp.clone();
    icmp[23] = 1;
    icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let packet =
        |time: Option<u64>, pid: i32, effective: i32, mut data: Vec<u8>, source: u8, section| {
            data[29] = source;
            let process = |pid| ProcessIdentity {
                pid: Some(pid),
                name: Some(format!("app-{pid}")),
            };
            ObservedFrame {
                observation: Observation {
                    timestamp_ticks: time,
                    ticks_per_second: time.map(|_| 1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section,
                    linktype: 1,
                    original_len: data.len() as u32,
                    data,
                },
                attribution: Some(ProcessAttribution {
                    process: Some(process(pid)),
                    effective_process: Some(process(effective)),
                }),
                direction: None,
            }
        };
    let source = SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    session
        .append_live_evidenced(vec![
            packet(Some(10), 2, 2, udp.clone(), 1, 0),
            packet(Some(11), 3, 3, udp.clone(), 3, 0),
        ])
        .unwrap();
    let first_app = packet_app_key(&session, 0).unwrap();
    let app_scope = PageScope::Application(Some(first_app.clone()));
    let address_scope = PageScope::Address("192.0.2.1".parse().unwrap(), AddressDirection::Source);
    let scopes = [app_scope, address_scope];
    let range = (-2.0, 2.0);
    let mut lanes = Vec::new();
    let mut catalog = None;
    IndexedCatalog::refresh(&mut catalog, &session);
    let catalog_revision = catalog.as_ref().unwrap().revision;
    let catalog_ptr = catalog.as_ref().unwrap().keys.as_ptr();
    let initial = scopes
        .iter()
        .map(|scope| {
            let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
            (
                view.revision,
                view.protocol_bins.clone(),
                view.points.clone().unwrap(),
                view.protocol_totals.clone(),
            )
        })
        .collect::<Vec<_>>();

    session
        .append_live_evidenced(vec![
            packet(Some(11), 3, 99, udp.clone(), 3, 0),
            packet(Some(1), 2, 2, icmp.clone(), 1, 1),
        ])
        .unwrap();
    IndexedCatalog::refresh(&mut catalog, &session);
    assert_eq!(catalog.as_ref().unwrap().revision, catalog_revision);
    assert_eq!(catalog.as_ref().unwrap().keys.as_ptr(), catalog_ptr);
    for (scope, (revision, bins, points, totals)) in scopes.iter().zip(&initial) {
        let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
        assert_eq!(view.revision, *revision);
        assert!(std::sync::Arc::ptr_eq(&view.protocol_bins, bins));
        assert!(std::sync::Arc::ptr_eq(
            view.points.as_ref().unwrap(),
            points
        ));
        assert!(std::sync::Arc::ptr_eq(&view.protocol_totals, totals));
    }

    // Out-of-window and untimed arrivals can change the ordered full-track
    // totals without affecting the timestamp list or any displayed bin.
    session
        .append_live_evidenced(vec![
            packet(Some(12), 2, 2, icmp.clone(), 1, 0),
            packet(None, 2, 2, icmp.clone(), 1, 0),
        ])
        .unwrap();
    for (scope, (_, bins, points, totals)) in scopes.iter().zip(&initial) {
        let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
        assert!(std::sync::Arc::ptr_eq(&view.protocol_bins, bins));
        assert!(std::sync::Arc::ptr_eq(
            view.points.as_ref().unwrap(),
            points
        ));
        assert!(!std::sync::Arc::ptr_eq(&view.protocol_totals, totals));
        assert_eq!(
            view.protocol_totals.as_ref(),
            &[("ICMP".to_owned(), 2), ("UDP".to_owned(), 1)]
        );
    }

    // A late frame before the opening timestamp must keep earlier entries at
    // their old coordinates, so it lands exactly on the second half-open bin.
    session
        .append_live_evidenced(vec![packet(Some(9), 2, 2, icmp, 1, 0)])
        .unwrap();
    for scope in &scopes {
        let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
        assert_eq!(
            view.protocol_bins.as_ref(),
            &[
                ("ICMP".to_owned(), vec![0, 1, 0, 0]),
                ("UDP".to_owned(), vec![0, 0, 1, 0]),
            ]
        );
        assert_eq!(
            view.points
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| (p.id, p.time))
                .collect::<Vec<_>>(),
            [(6, -1.0), (0, 0.0)]
        );
        let shifted = &indexed_lane(&mut lanes, &session, scope.clone(), (0.0, 3.0), 3).view;
        assert_eq!(
            shifted
                .points
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>(),
            [0, 4]
        );
    }

    session
        .append_live_evidenced(vec![packet(Some(20), 1, 1, udp.clone(), 3, 0)])
        .unwrap();
    IndexedCatalog::refresh(&mut catalog, &session);
    let keys = &catalog.as_ref().unwrap().keys;
    assert_eq!(
        keys.iter()
            .map(|k| k.as_ref().unwrap().pid)
            .collect::<Vec<_>>(),
        [Some(1), Some(2), Some(3)]
    );
    assert_eq!(keys[1].as_ref(), Some(&first_app));

    let mut replacement = Session::new_live(source).unwrap();
    replacement
        .append_live_evidenced(vec![packet(Some(60), 2, 2, udp, 1, 0)])
        .unwrap();
    for scope in &scopes {
        let view = &indexed_lane(&mut lanes, &replacement, scope.clone(), (0.0, 3.0), 3).view;
        assert_eq!(view.total, 1);
        assert_eq!(view.points.as_ref().unwrap()[0].id, 0);
    }
}

#[test]
fn focusing_a_retained_live_selection_restores_prior_view_within_data_without_refollowing() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let source = SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    };
    let bytes = source::sample().raw(0).unwrap();
    let packet = |seconds| Observation {
        timestamp_ticks: Some(seconds),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: bytes.len() as u32,
        data: bytes.clone(),
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    session
        .append_live(vec![packet(0), packet(22), packet(100)])
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.capture_session_started = true;
    app.set_scope(TrackScope::App(None));
    app.selection = Some((20.0, 25.0));
    app.rebuild_filter();
    app.follow_latest();
    let saved = app.view;
    assert!(saved.1 > app.session.duration());
    app.focus_selection();
    assert_eq!(app.view, (20.0, 25.0));
    assert!(!app.follow_live);
    assert_eq!(app.previous_view, Some(saved));

    app.handle_capture_event(platform::CaptureEvent::Batch {
        source,
        observations: vec![packet(23), packet(102)],
    });
    wait_for_preparation(&mut app);
    app.update_capture(&egui::Context::default());
    assert_eq!(app.session.duration(), 102.0);
    assert_eq!(app.view, (20.0, 25.0));
    assert_eq!(app.selection_snapshot().unwrap().1, [1, 3]);

    app.previous_view();
    assert_eq!(app.view, saved);
    assert_eq!(app.selection, Some((20.0, 25.0)));
    assert!(app.track_scope == TrackScope::App(None));
    assert!(!app.follow_live);
    app.follow_latest();
    assert!(app.follow_live);
    assert_ne!(app.view, saved);
}

#[test]
fn process_lane_gestures_share_the_detail_view_and_leave_scroll_and_selection_owned() {
    use egui::{Event, Modifiers, MouseWheelUnit, PointerButton};
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let raw = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "gesture fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live_evidenced(
            (0..120)
                .map(|t| {
                    let mut frame = attributed_test_frame(Observation {
                        timestamp_ticks: Some(t),
                        ticks_per_second: Some(1),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: raw.len() as u32,
                        data: raw.clone(),
                    });
                    let process = frame
                        .attribution
                        .as_mut()
                        .unwrap()
                        .process
                        .as_mut()
                        .unwrap();
                    process.name = Some(format!("process-{:02}", t % 16));
                    process.pid = Some((100 + t % 16) as i32);
                    frame
                })
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    app.load(session, "test".into());
    app.view = (40.0, 90.0);
    app.overview_context = Some((20.0, 120.0));
    app.selection = Some((60.0, 70.0));
    let span = app.view.1 - app.view.0;
    let overview = app.overview_range();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    test_expand_process_names(&ctx, &app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let chart = |output: &egui::FullOutput| {
        let full = visible_pid_lane(output, 300.0);
        Rect::from_min_max(
            egui::pos2(
                full.left() + timeline_ui::track_gutter(full.width()),
                full.top(),
            ),
            full.max,
        )
    };
    let wheel = |x, y| Event::MouseWheel {
        unit: MouseWheelUnit::Point,
        delta: egui::vec2(x, y),
        modifiers: Modifiers::NONE,
    };
    let first = run(&mut app, vec![]);
    let initial_page: Vec<_> = app
        .indexed_lanes
        .iter()
        .map(|lane| lane.scope.clone())
        .collect();
    let point = chart(&first).center();
    run(
        &mut app,
        vec![Event::PointerMoved(point), wheel(0.0, -140.0)],
    );
    for _ in 0..5 {
        run(&mut app, vec![]);
    }
    let after_scroll = run(&mut app, vec![]);
    assert_eq!(app.view, (40.0, 90.0));
    assert!(
        app.indexed_lanes
            .iter()
            .any(|lane| !initial_page.contains(&lane.scope)),
        "vertical wheel scrolls process rows"
    );
    let plot = chart(&after_scroll);
    let at = |fraction| egui::pos2(plot.left() + plot.width() * fraction, plot.center().y);
    let pointer = at(0.45);
    let anchor = Analyzer::x_time(plot, pointer.x, app.view);
    run(
        &mut app,
        vec![Event::PointerMoved(pointer), Event::Zoom(1.25)],
    );
    assert!((app.view.1 - app.view.0 - span / 1.25).abs() < 1e-6);
    assert!((Analyzer::x_time(plot, pointer.x, app.view) - anchor).abs() < 1e-5);
    let zoomed = app.view;
    run(&mut app, vec![wheel(35.0, 0.0)]);
    assert!(app.view.0 < zoomed.0);
    assert_eq!(app.selection, Some((60.0, 70.0)));
    assert_eq!(app.overview_range(), overview);

    let old = app.view;
    run(
        &mut app,
        timeline_pointer(pointer, PointerButton::Secondary, true),
    );
    let drag_to = at(0.66);
    run(&mut app, vec![Event::PointerMoved(drag_to)]);
    run(
        &mut app,
        timeline_pointer(drag_to, PointerButton::Secondary, false),
    );
    assert!(app.view.0 < old.0);
    assert!(app.pan_origin.is_none());
    let old = app.view;
    let end = at(0.30);
    run(
        &mut app,
        timeline_pointer(pointer, PointerButton::Primary, true),
    );
    run(&mut app, vec![Event::PointerMoved(end)]);
    assert!(app.selection_editing());
    run(&mut app, vec![Event::Zoom(1.25)]);
    run(
        &mut app,
        timeline_pointer(end, PointerButton::Primary, false),
    );
    assert_eq!(app.view, old);
    let (a, b) = app.selection.unwrap();
    assert!((a - Analyzer::x_time(plot, end.x, old)).abs() < 1e-5);
    assert!((b - Analyzer::x_time(plot, pointer.x, old)).abs() < 1e-5);
    let scope = app.indexed_scope().unwrap();
    let exact = app
        .session
        .with_frame_range(&app.frame_query(scope), a, b, |frames| {
            frames.ids().collect::<Vec<_>>()
        });
    assert_eq!(app.filtered_page(0, 20), exact);

    let custom = app.add_custom_track(
        "Shared custom track".to_owned(),
        PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(app.session.packets[0].protocol.clone()),
        }]])
        .unwrap(),
    );
    app.reveal_custom_track = Some(custom);
    let shown = run(&mut app, vec![]);
    let custom_label = shown
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text() == "Shared custom track"
                    && shape.clip_rect.contains(text.pos) =>
            {
                Some(text.pos)
            }
            _ => None,
        })
        .expect("custom track label");
    let custom_row = shown
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if rect.rect.contains(custom_label)
                    && (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1 =>
            {
                Some(rect.rect.intersect(shape.clip_rect))
            }
            _ => None,
        })
        .expect("custom track row");
    let custom_chart = Rect::from_min_max(
        egui::pos2(
            custom_row.left() + timeline_ui::track_gutter(custom_row.width()),
            custom_row.top(),
        ),
        custom_row.max,
    );
    assert!(shown.shapes.iter().any(|shape| matches!(&shape.shape,
        egui::Shape::Text(text)
            if text.galley.text() == "Shared custom track"
                && custom_chart.y_range().contains(text.pos.y)
    )));
    let before_custom = app.view;
    let delta = f64::from(28.0_f32 / custom_chart.width()) * (before_custom.1 - before_custom.0);
    run(
        &mut app,
        vec![
            Event::PointerMoved(custom_chart.center()),
            wheel(-28.0, 0.0),
        ],
    );
    assert!((app.view.0 - before_custom.0 - delta).abs() < 1e-9);
    assert!((app.view.1 - before_custom.1 - delta).abs() < 1e-9);
    assert_eq!(app.overview_range(), overview);
    assert_eq!(app.selection, Some((a, b)));
    assert!(matches!(app.track_scope, TrackScope::App(_)));
    assert_eq!(app.filtered_page(0, 20), exact);

    let updated = run(&mut app, vec![]);
    for time in [a, b] {
        let expected_x = pixel_edge(
            custom_chart.left()
                + ((time - app.view.0) / (app.view.1 - app.view.0)) as f32 * custom_chart.width(),
            ctx.pixels_per_point(),
        );
        let guide_rows: Vec<_> = updated
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::LineSegment { points, stroke }
                    if stroke.color == with_alpha(TIME_SELECTION, 160)
                        && points[0].x == expected_x
                        && points[1].x == expected_x =>
                {
                    Some((points[0].y, points[1].y))
                }
                _ => None,
            })
            .collect();
        assert!(guide_rows.contains(&(custom_chart.top(), custom_chart.bottom())));
        assert!(
            guide_rows
                .iter()
                .any(|(top, bottom)| *bottom < custom_chart.top()
                    && *bottom - *top > TRACK_ROW_HEIGHT)
        );
    }
}

#[test]
fn workspace_publishes_exact_packet_rows_in_the_pointer_pass_for_chart_and_track_drags() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let bytes = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live_evidenced(
            (0..3000)
                .map(|id| Observation {
                    timestamp_ticks: Some(id),
                    ticks_per_second: Some(40),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: bytes.len() as u32,
                    data: bytes.clone(),
                })
                .map(attributed_test_frame)
                .collect(),
        )
        .unwrap();

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    app.load(session, "test".into());
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    test_packet_page(&ctx, &mut app);
    test_expand_process_names(&ctx, &app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        );
        output.shapes
    };
    let output = run(&mut app, vec![]);
    let plot = output
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.width() > 440.0 => Some(r.rect),
            _ => None,
        })
        .max_by(|a, b| a.height().total_cmp(&b.height()))
        .expect("main plot");
    let from = egui::pos2(plot.left() + plot.width() * 0.15, plot.center().y);
    let to = egui::pos2(plot.left() + plot.width() * 0.72, from.y);
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    let assert_exact = |app: &Analyzer, output: &[egui::epaint::ClippedShape]| {
        let (a, b) = app.selection.expect("the active selection");
        let expected = app
            .session
            .time_indices(0, a.min(b), a.max(b))
            .collect::<Vec<_>>();
        assert_eq!(app.filtered_len(), expected.len());
        assert!(expected.len() > 500 && app.filtered.is_empty());
        assert_eq!(app.filtered_page(0, 4), expected[..4]);
        assert_eq!(
            app.filtered_page(expected.len() - 4, 4),
            expected[expected.len() - 4..]
        );
        let labels = output
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let amount=theme::grouped_u64(expected.len() as u64);
        let summary = format!("命中 {amount} / {amount} 帧");
        assert!(labels.contains(&"报文"));
        assert_eq!(labels.iter().filter(|item| **item==summary).count(),1);
        assert!(!labels.iter().any(|text|text.starts_with("报文 · ")));
        assert!(labels.contains(&format!("#{}", expected[expected.len() - 1] + 1).as_str()));
    };

    let _ = run(
        &mut app,
        vec![egui::Event::PointerMoved(from), button(from, true)],
    );
    let output = run(&mut app, vec![egui::Event::PointerMoved(to)]);
    assert!(app.selection_editing());
    assert!(matches!(
        app.selection_snapshot(),
        Err("请先完成选区拖动。")
    ));
    assert_exact(&app, &output);

    let _ = run(&mut app, vec![button(to, false)]);
    let selection = app.selection.unwrap();
    let _ = run(
        &mut app,
        vec![egui::Event::PointerMoved(to), button(to, true)],
    );
    let extended = to + egui::vec2(plot.width() * 0.08, 0.0);
    let output = run(&mut app, vec![egui::Event::PointerMoved(extended)]);
    assert!(app.selection_editing());
    assert_eq!(app.selection.unwrap().0, selection.0);
    assert!(app.selection.unwrap().1 > selection.1);
    assert_exact(&app, &output);

    let output = run(&mut app, vec![button(extended, false)]);
    assert!(!app.selection_editing());
    assert_exact(&app, &output);

    let pid = output
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text() == "PID 141" && shape.clip_rect.contains(text.pos) =>
            {
                Some(text.pos)
            }
            _ => None,
        })
        .expect("expanded process label");
    let lane = output
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(r)
                if r.rect.contains(pid)
                    && r.rect.top() > plot.bottom()
                    && (r.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1 =>
            {
                Some(r.rect.intersect(shape.clip_rect))
            }
            _ => None,
        })
        .expect("visible application lane");
    let lane_chart_left = lane.left() + timeline_ui::track_gutter(lane.width());
    let lane_chart_width = lane.right() - lane_chart_left;
    let from = egui::pos2(lane_chart_left + lane_chart_width * 0.24, lane.center().y);
    let to = egui::pos2(lane_chart_left + lane_chart_width * 0.75, from.y);
    let _ = run(
        &mut app,
        vec![egui::Event::PointerMoved(from), button(from, true)],
    );
    let output = run(&mut app, vec![egui::Event::PointerMoved(to)]);
    assert!(app.track_drag_start.is_some());
    assert!(app.track_scope == TrackScope::App(packet_app_key(&app.session, 0)));
    assert_exact(&app, &output);
}

/// eframe calls raw_input_hook on the root only. Native immediate viewports
/// share the same context; separate test contexts cannot catch glyph corruption.
#[test]
fn root_and_inspector_share_the_same_glyph_coordinates() {
    use eframe::App as _;
    let ctx = egui::Context::default();
    ctx.set_embed_viewports(false);
    let mut shared = SharedAnalyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    const SIDE: usize = 8192;
    let input = |id| {
        let mut raw = egui::RawInput {
            viewport_id: id,
            max_texture_side: Some(SIDE),
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(720.0, 480.0))),
            ..Default::default()
        };
        raw.viewports.entry(id).or_default().native_pixels_per_point = Some(2.0);
        raw
    };
    egui::Context::set_immediate_viewport_renderer(move |ctx, mut viewport| {
        let _ = ctx.run(input(viewport.ids.this), |child| (viewport.viewport_ui_cb)(child));
    });
    for pass in 0..4 {
        let mut raw = input(egui::ViewportId::ROOT);
        if pass > 0 {
            // winit sends the limit with the first frame only.
            raw.max_texture_side = None;
        }
        shared.raw_input_hook(&ctx, &mut raw);
        let _ = ctx.run(raw, |root| {
            let header = || root.fonts(|f| f.layout_no_wrap(
                "Open 42 · 本机 设置".to_string(), egui::FontId::proportional(14.0), egui::Color32::BLACK,
            ));
            let before = header();
            assert_eq!(root.fonts(|f| f.max_texture_side()), SIDE);
            root.show_viewport_immediate(
                egui::ViewportId::from_hash_of("packet-details"),
                egui::ViewportBuilder::default(),
                |child, _| {
                    child.fonts(|f| f.layout_no_wrap(
                        "TCP / IPv6 地址与原始字节".to_string(), egui::FontId::proportional(17.0),
                        egui::Color32::BLACK,
                    ));
                },
            );
            let after = header();
            let uv = |text: &egui::Galley| {
                text.rows.iter().flat_map(|row| &row.visuals.mesh.vertices)
                    .map(|vertex| vertex.uv).collect::<Vec<_>>()
            };
            assert!(!uv(&before).is_empty());
            assert_eq!(uv(&before), uv(&after), "toolbar glyphs moved during native Inspector pass");
        });
    }
}

#[test]
fn workspace_dismisses_details_only_on_a_root_click_outside_both_panes() {
    use egui::{Event, Modifiers, PointerButton};

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx.set_embed_viewports(false);
    let child = egui::Context::default();
    theme::install_numeric_font(&child);
    let child_events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let events = child_events.clone();
    let detail_ids = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let reported_ids = detail_ids.clone();
    egui::Context::set_immediate_viewport_renderer(move |_, mut viewport| {
        reported_ids.borrow_mut().push(viewport.ids.this);
        let mut input = egui::RawInput {
            viewport_id: viewport.ids.this,
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(360.0, 640.0))),
            events: events.take(),
            ..Default::default()
        };
        input.viewports.entry(viewport.ids.this).or_default();
        let _ = child.run(input, |ctx| (viewport.viewport_ui_cb)(ctx));
    });

    let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0));
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.drawer_fallback = true;
    app.selection = None;
    app.view = (0.0, app.session.duration());
    app.rebuild_filter();
    test_packet_page(&ctx, &mut app);
    test_expand_process_names(&ctx, &app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut time = 0.0;
    let mut run = |app: &mut Analyzer, focused, events| {
        time += 0.02;
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                time: Some(time),
                focused,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let pointer = |pos, button, pressed| Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let primary = |pos, pressed| pointer(pos, PointerButton::Primary, pressed);
    let click = |pos| {
        vec![
            Event::PointerMoved(pos),
            primary(pos, true),
            primary(pos, false),
        ]
    };
    let label = |output: &egui::FullOutput, name: &str| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == name => {
                Some(text.pos + text.galley.size() * 0.5)
            }
            _ => None,
        })
    };

    let _ = run(&mut app, true, vec![]);
    let output = run(&mut app, true, vec![]);
    let plot = output
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.width() > 420.0 => {
                Some(r.rect.intersect(shape.clip_rect))
            }
            _ => None,
        })
        .max_by(|a, b| a.height().total_cmp(&b.height()))
        .expect("main plot");
    let frame_time = app.session.packets[20].time;
    let position = egui::pos2(
        plot.left() + (frame_time / app.view.1) as f32 * plot.width(),
        plot.center().y,
    );
    let _ = run(&mut app, true, click(position));
    assert!(app.drawer_open, "the plot click opens its packet");
    assert_eq!(app.selected, Some(20));

    // A row click in the list changes packets and leaves the drawer open.
    // Timeline click auto-scrolls frame #20 into view, so pick a visible neighbor row != 20.
    let output = run(&mut app, true, vec![]);
    let (clicked_id, row) = (0..app.session.packets.len())
        .rev()
        .filter(|&id| id != 20)
        .find_map(|id| {
            visible_text(&output, |t| t == format!("#{}", id + 1)).map(|rect| (id, rect.center()))
        })
        .expect("visible packet row");
    let _ = run(&mut app, true, click(row));
    assert!(app.drawer_open && app.selected == Some(clicked_id));
    let _ = run(&mut app, true, vec![]);
    let ids = detail_ids.borrow();
    let expected_id = egui::ViewportId::from_hash_of("packet-details");
    assert!(
        ids.len() >= 2 && ids.iter().all(|&id| id == expected_id),
        "switching frames must reuse the detail viewport"
    );
    drop(ids);
    app.selected_field = Some((0, 1));

    // The child receives and processes its input separately from the root.
    *child_events.borrow_mut() = click(egui::pos2(250.0, 300.0));
    let _ = run(&mut app, true, vec![]);
    assert!(app.drawer_open);
    let selected_field = app.selected_field;
    assert!(selected_field.is_some());
    assert_eq!(app.selected, Some(clicked_id), "after child click");

    let empty_list = egui::pos2(
        screen.right() - 200.0,
        visible_text(&output, |t| t.starts_with("查找协议"))
            .unwrap()
            .bottom()
            + 8.0,
    );
    let _ = run(&mut app, true, click(empty_list));
    assert_eq!(app.selected, Some(clicked_id));
    assert!(
        app.drawer_open,
        "empty space in the packet pane is protected"
    );

    let outside = egui::pos2(340.0, screen.bottom() - 8.0);
    let _ = run(&mut app, false, click(outside));
    assert!(
        app.drawer_open,
        "an unfocused root cannot dismiss the drawer"
    );

    let _ = run(
        &mut app,
        true,
        vec![
            Event::PointerMoved(outside),
            Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(12.0, 0.0),
                modifiers: Modifiers::NONE,
            },
        ],
    );
    assert!(app.drawer_open, "wheel motion is not a primary click");
    assert_eq!(app.selected, Some(clicked_id), "after wheel");
    let pan = plot.center();
    let _ = run(
        &mut app,
        true,
        vec![
            Event::PointerMoved(pan),
            pointer(pan, PointerButton::Middle, true),
        ],
    );
    let panned = pan + egui::vec2(85.0, 0.0);
    let _ = run(&mut app, true, vec![Event::PointerMoved(panned)]);
    let _ = run(
        &mut app,
        true,
        vec![pointer(panned, PointerButton::Middle, false)],
    );
    assert!(app.drawer_open, "chart panning leaves the drawer open");
    assert_eq!(app.selected, Some(clicked_id), "after pan");
    let _ = run(&mut app, true, vec![primary(outside, true)]);
    let far = outside + egui::vec2(85.0, 0.0);
    let _ = run(
        &mut app,
        true,
        vec![Event::PointerMoved(far), primary(far, false)],
    );
    assert!(app.drawer_open, "an outside drag must not dismiss");
    assert_eq!(app.selected, Some(clicked_id), "after outside drag");

    // The timeline includes the actual gutter. Short movements crossing its
    // outer edge are still clicks to egui, but neither pair owns a dismissal.
    let timeline_gutter = egui::pos2(13.0, plot.center().y);
    let beside_gutter = egui::pos2(11.0, timeline_gutter.y);
    for (start, end) in [
        (timeline_gutter, beside_gutter),
        (beside_gutter, timeline_gutter),
    ] {
        let _ = run(
            &mut app,
            true,
            vec![Event::PointerMoved(start), primary(start, true)],
        );
        let _ = run(
            &mut app,
            true,
            vec![Event::PointerMoved(end), primary(end, false)],
        );
        assert!(app.drawer_open, "both ends must be outside the timeline");
        assert_eq!(
            app.selected,
            Some(clicked_id),
            "after crossing the timeline gutter"
        );
    }

    // The confirmation backdrop takes ownership, even over a packet row or
    // over otherwise-dismissable workspace background.
    app.pending = Some(Action::Start);
    let _ = run(&mut app, true, vec![]);
    let output = run(&mut app, true, vec![]);
    let cancel = label(&output, "取消").expect("confirmation cancel button");
    assert_eq!(app.selected, Some(clicked_id), "before backdrop clicks");
    let _ = run(&mut app, true, click(row));
    assert_eq!(
        app.selected,
        Some(clicked_id),
        "after the backdrop over the packet pane"
    );
    let _ = run(&mut app, true, click(outside));
    assert!(
        app.drawer_open,
        "the confirmation backdrop keeps the drawer open"
    );
    assert_eq!(
        app.selected,
        Some(clicked_id),
        "the confirmation backdrop owns the click"
    );
    let _ = run(&mut app, true, click(cancel));
    assert!(app.pending.is_none());
    assert!(app.drawer_open, "the cancel click does not fall through");

    let _ = run(&mut app, true, vec![]);
    let _ = run(&mut app, true, vec![primary(outside, true)]);
    assert!(app.drawer_open, "a press alone does not close the drawer");
    let _ = run(&mut app, true, vec![primary(outside, false)]);
    assert!(!app.drawer_open);
    assert_eq!(app.selected, Some(clicked_id));
    assert_eq!(app.selected_field, selected_field);

    app.drawer_fallback = true;
    let _ = run(&mut app, true, click(row));
    assert!(app.drawer_open && app.selected == Some(clicked_id));
    let output = run(&mut app, true, vec![]);
    let settings = label(&output, "设置").expect("outside settings toolbar button");
    let _ = run(&mut app, true, click(settings));
    assert!(
        app.show_settings,
        "the outside click still runs the toolbar action"
    );
    assert!(
        app.drawer_open,
        "embedded bottom inspector stays open on toolbar clicks"
    );
    assert_eq!(app.selected, Some(clicked_id));
    app.show_settings = false;
    let _ = run(&mut app, true, vec![]);
    let _ = run(&mut app, true, vec![]);
    app.drawer_fallback = true;
    let _ = run(&mut app, true, click(row));
    assert!(app.drawer_open && app.selected == Some(clicked_id));
    *child_events.borrow_mut() = vec![Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    }];
    let _ = run(&mut app, true, vec![]);
    assert!(
        !app.drawer_open,
        "the detail window still handles explicit closing"
    );
}

#[test]
fn left_track_new_button_opens_shared_editor_in_narrow_workspace() {
    use egui::{Event, PointerButton};
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    let initial = render(&mut app, vec![]);
    let mut click = |app: &mut Analyzer, output: &egui::FullOutput, label, text: Option<&str>| {
        let point = center(output, label);
        render(app, timeline_pointer(point, PointerButton::Primary, true));
        render(app, timeline_pointer(point, PointerButton::Primary, false));
        render(
            app,
            text.map(|value| Event::Text(value.to_owned()))
                .into_iter()
                .collect(),
        )
    };
    let editor = click(&mut app, &initial, "＋ 新建轨道", None);
    let named = click(
        &mut app,
        &editor,
        "留空则按筛选条件自动命名",
        Some("自定义测试轨"),
    );
    let ready = click(
        &mut app,
        &named,
        "输入要匹配的地址、协议或摘要",
        Some("udp"),
    );
    click(&mut app, &ready, "应用", None);
    assert_eq!(app.custom_tracks.len(), 1);
    assert_eq!(app.custom_tracks[0].display_name(), "自定义测试轨");
    assert_eq!(
        packet_filter_ui::filter_label(&app.custom_tracks[0].filter),
        "内容 包含 udp"
    );
}

#[test]
fn existing_address_track_opens_and_roundtrips_shared_editor() {
    use egui::PointerButton;
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction: source::AddressDirection::Either,
            matcher: "198.51".parse().unwrap(),
        },
    }]])
    .unwrap();
    let id = app.add_custom_track("地址轨".into(), filter.clone());
    app.show_custom_tracks = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    render(&mut app, vec![]);
    let manager = render(&mut app, vec![]);
    let mut click = |app: &mut Analyzer, output: &egui::FullOutput, label| {
        let point = center(output, label);
        render(app, timeline_pointer(point, PointerButton::Primary, true));
        render(app, timeline_pointer(point, PointerButton::Primary, false));
        render(app, vec![])
    };
    let editor = click(&mut app, &manager, "编辑");
    click(&mut app, &editor, "应用");
    assert_eq!(app.custom_track(id).unwrap().display_name(), "地址轨");
    assert_eq!(app.custom_track(id).unwrap().filter, filter);
}

#[test]
fn chart_style_defaults_to_smooth_and_keeps_session_choice_on_load() {
    let ctx = egui::Context::default();
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    assert!(matches!(app.chart_style, ChartStyle::Smooth));
    app.chart_style = ChartStyle::Line;
    app.load(source::sample(), "替换会话".into());
    assert!(matches!(app.chart_style, ChartStyle::Line));
    app.show_settings = true;
    app.initial_placement_pending = false;
    // egui receives logical points after display scaling. Exercise the settings page at
    // the actual logical size of a 780 × 560 window using the largest supported scale.
    ctx.set_zoom_factor(1.3);
    let viewport = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0) / 1.3);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(viewport),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        )
    };
    let bounds = |output: &egui::FullOutput, label: &str| {
        // Settings render above the main workspace, whose timeline also has a title.
        output.shapes.iter().rev().find_map(|shape| {
            let egui::Shape::Text(text) = &shape.shape else {
                return None;
            };
            if text.galley.text() != label {
                return None;
            }
            let rect = Rect::from_min_size(text.pos, text.galley.size());
            (viewport.contains_rect(rect) && shape.clip_rect.expand(1.0).contains_rect(rect))
                .then_some(rect)
        })
    };
    let _ = render(vec![]);
    let general = render(vec![]);
    for label in [
        "通用",
        "采集",
        "远端",
        "90%",
        "100%",
        "110%",
        "120%",
        "130%",
        "减弱界面动效",
    ] {
        assert!(
            bounds(&general, label).is_some(),
            "clipped general control {label}"
        );
    }
    assert!(
        (bounds(&general, "恢复默认").unwrap().center().y
            - bounds(&general, "110%").unwrap().center().y)
            .abs()
            < 2.0,
        "the reset action shares the scale control row"
    );
    assert!(bounds(&general, "使用紧凑窗口").is_none());
    assert!(bounds(&general, "打开 Retis 报告…").is_none());

    // Scroll inside the General settings page to verify timeline and collapsible diagnostics cards.
    let scroll_anchor = bounds(&general, "减弱界面动效").unwrap().center();
    let mut scrolled = render(vec![
        egui::Event::PointerMoved(scroll_anchor),
        egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -340.0),
            modifiers: egui::Modifiers::NONE,
        },
    ]);
    for _ in 0..24 {
        if bounds(&scrolled, "高级诊断").is_some() {
            break;
        }
        scrolled = render(vec![
            egui::Event::PointerMoved(scroll_anchor),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -60.0),
                modifiers: egui::Modifiers::NONE,
            },
        ]);
    }
    for label in [
        "柱状",
        "折线",
        "平滑",
        "跨轨标记选区两端",
        "显示无活动轨道",
        "当前会话",
        "新会话默认",
        "高级诊断",
    ] {
        assert!(
            bounds(&scrolled, label).is_some(),
            "clipped timeline/diagnostics control {label}"
        );
    }
    // Expand collapsible Diagnostics inside General and scroll to verify diagnostic tools.
    let diag = bounds(&scrolled, "高级诊断").unwrap().center();
    let _ = render(timeline_pointer(diag, egui::PointerButton::Primary, true));
    let _ = render(timeline_pointer(diag, egui::PointerButton::Primary, false));
    let _ = render(vec![
        egui::Event::PointerMoved(scroll_anchor),
        egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -260.0),
            modifiers: egui::Modifiers::NONE,
        },
    ]);
    let mut expanded = render(vec![]);
    for _ in 0..24 {
        if bounds(&expanded, "打开 Retis 报告…").is_some() {
            break;
        }
        expanded = render(vec![]);
    }
    assert!(bounds(&expanded, "打开 Retis 报告…").is_some());

    // Switch to Recording via the segmented tab.
    let recording_tab = bounds(&expanded, "采集").unwrap().center();
    let _ = render(timeline_pointer(
        recording_tab,
        egui::PointerButton::Primary,
        true,
    ));
    let _ = render(timeline_pointer(
        recording_tab,
        egui::PointerButton::Primary,
        false,
    ));
    let recording = render(vec![]);
    #[cfg(target_os = "macos")]
    for label in [
        "网卡",
        "刷新网卡",
        "采集条件",
        "采集进程归属（macOS）",
        "实时保存索引",
    ] {
        assert!(
            bounds(&recording, label).is_some(),
            "clipped recording control {label}"
        );
    }
    assert!(bounds(&recording, "远端工作台").is_none());
    assert!(bounds(&recording, "打开 Retis 报告…").is_none());

    // Segmented tabs remain keyboard reachable via Tab + Enter.
    let key = |key, pressed| egui::Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let remote_tab = bounds(&recording, "远端").unwrap().center();
    let focused = || {
        ctx.memory(|m| m.focused())
            .and_then(|id| ctx.read_response(id))
            .is_some_and(|r| {
                r.layer_id.id == egui::Id::new("workbench-settings")
                    && r.sense.senses_click()
                    && r.rect.height() < 40.0
                    && r.rect.contains(remote_tab)
            })
    };
    for _ in 0..64 {
        if focused() {
            break;
        }
        let _ = render(vec![key(egui::Key::Tab, true), key(egui::Key::Tab, false)]);
    }
    assert!(focused(), "remote segmented tab is reachable by keyboard");
    let _ = render(vec![key(egui::Key::Enter, true)]);
    let _ = render(vec![key(egui::Key::Enter, false)]);
    let remote = render(vec![]);
    assert!(bounds(&remote, "连接配置").is_some());
}

#[test]
fn narrow_filter_body_scrolls_without_moving_footer_or_timeline() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let base = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "scroll fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frames = (1..=16)
        .map(|n| {
            let mut data = base.clone();
            data[29] = n as u8;
            Observation {
                timestamp_ticks: Some(n),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            }
        })
        .collect();
    session.append_live(frames).unwrap();
    let unique_sources = (0..session.packets.len())
        .map(|index| session.packet_endpoints(index).0)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        unique_sources.len(),
        16,
        "fixture must produce at least eight distinct source IPs"
    );
    let ctx = egui::Context::default();
    ctx.set_pixels_per_point(1.3);
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "scroll fixture".into());
    app.filter_panel_open = true;
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    render(&mut app, vec![]);
    let before = render(&mut app, vec![]);
    let header = |out: &egui::FullOutput| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text()=="报文" => {
                    Some(text.visual_bounding_rect())
                }
                _ => None,
            })
            .expect("fixed segmented mode header")
    };
    let plot = |out: &egui::FullOutput| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == TIMELINE_BG && rect.rect.width() > 200.0 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .expect("left timeline")
    };
    let before_header = header(&before);
    let before_plot = plot(&before);
    let anchor_top =
        |out: &egui::FullOutput| visible_text(out, |text| text == "两端").unwrap().top();
    let anchor_before = anchor_top(&before);
    let option = |out: &egui::FullOutput| {
        out.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text().parse::<std::net::IpAddr>().is_ok()
                    && shape.clip_rect.left() > 480.0 =>
            {
                let rect = text.visual_bounding_rect().intersect(shape.clip_rect);
                rect.is_positive().then_some(rect)
            }
            _ => None,
        })
    };
    let pointer = option(&before)
        .expect("visible address filter option")
        .center();
    render(&mut app, vec![egui::Event::PointerMoved(pointer)]);
    let mut visible = false;
    let first_option = option(&before);
    let mut moved = false;
    for _ in 0..8 {
        render(
            &mut app,
            vec![egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -150.0),
                modifiers: egui::Modifiers::NONE,
            }],
        );
        let after = render(&mut app, vec![]);
        assert_eq!(header(&after), before_header);
        assert_eq!(plot(&after), before_plot);
        assert_eq!(anchor_top(&after), anchor_before);
        moved |= option(&after) != first_option;
        visible |= after.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("更多（") => shape
                .clip_rect
                .expand(1.0)
                .contains_rect(text.visual_bounding_rect()),
            _ => false,
        });
        if visible && moved {
            break;
        }
    }
    assert!(moved, "the right filter content actually scrolls");
    assert!(visible, "the More control becomes visible after scrolling");
}

#[test]
fn filtered_packet_page_shares_one_filter_toggle_and_can_show_all_frames() {
    for (width, height) in [(780.0, 560.0), (1280.0, 800.0)] {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut app = test_app();
        app.initial_placement_pending = false;
        app.load(source::sample(), "sample".into());
        app.apply_packet_filters(
            PacketFilterSet::from_rows(vec![vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("UDP".into()),
            }]])
            .unwrap(),
        );
        test_packet_page(&ctx, &mut app);
        let mut frame = eframe::Frame::_new_kittest();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        assert!(
            labels
                .iter()
                .filter(|&&label| label == "筛选 (1)")
                .count()
                == 1,
            "shared bar must provide a single filter toggle: {labels:?}"
        );
        assert!(
            labels.contains(&"全部报文"),
            "filtered packet page must keep compact 全部报文 reset button"
        );
        assert!(!labels.contains(&"筛选"));
        // Switching to all rows must suspend the already open filter panel,
        // not present unfiltered rows as matches for the earlier query.
        app.filter_panel_open = true;
        let rules = app.packet_filters.clone();
        ctx.data_mut(|data| {
            data.insert_temp(
                egui::Id::new(("show-all-packets", app.session_generation)),
                true,
            )
        });
        let raw = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
        let raw_labels: Vec<_> = raw
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        assert_eq!(
            raw_labels
                .iter()
                .filter(|&&label| label == "返回筛选结果")
                .count(),
            1
        );
        assert!(!raw_labels.contains(&"筛选"));
        let status = visible_text(&raw, |text| text.starts_with("全部报文 · ")).unwrap();
        let back = visible_text(&raw, |text| text == "返回筛选结果").unwrap();
        assert!((status.center().y - back.center().y).abs() <= 2.);
        assert!(status.right() < back.left());
        assert!(!raw_labels.iter().any(|s| s.starts_with("已筛选") || s.starts_with("筛选 (")
            || s.starts_with("命中 ") || s.contains("高级筛选") || *s == "清空"));
        for pressed in [true, false] {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                    events: timeline_pointer(back.center(), egui::PointerButton::Primary, pressed),
                    ..Default::default()
                },
                |ctx| eframe::App::update(&mut app, ctx, &mut frame),
            );
        }
        assert!(!app.show_all_packets(&ctx));
        assert_eq!(app.packet_filters, rules);
        assert!(app.filter_panel_open);
    }
}

#[test]
fn pinned_track_reentry_edits_intersections_without_duplicate_temporary_filter() {
    let mut app = test_app();
    app.load(source::sample(), "sample".into());
    let condition = |protocol: &str| FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol(protocol.into()),
    };
    let base = PacketFilterSet::from_rows(vec![vec![condition("UDP")]]).unwrap();
    let parent = app.add_custom_track("parent".into(), base.clone());
    app.choose_custom_track(parent);
    let facets =
        PacketFilterSet::from_rows(vec![vec![condition("UDP")], vec![condition("TCP")]]).unwrap();
    app.apply_packet_filters(facets.clone());
    app.pin_applied_filter().unwrap();
    let child = app.custom_tracks.last().unwrap().id;
    let original = base.intersect(&facets);
    assert_eq!(app.custom_track(child).unwrap().filter, original);
    app.set_scope(TrackScope::Overall);
    app.choose_custom_track(child);
    assert!(
        app.packet_filters.is_empty(),
        "pinned criteria must not remain as a second filter"
    );
    assert_eq!(app.custom_track(parent).unwrap().filter, base);
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(2)));
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    app.initial_placement_pending = false;
    app.filter_panel_open = true;
    let mut frame = eframe::Frame::_new_kittest();
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 800.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    for text in ["编辑轨道条件…", "UDP  ×", "TCP  ×"] {
        assert!(
            output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(label) if label.galley.text() == text)),
            "missing directly editable track condition {text}"
        );
    }
    let count = |app: &Analyzer, scope, filter| {
        let query = FrameQuery {
            section: app.session.active_section,
            scope,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter,
        };
        app.session
            .with_frame_range(&query, 0.0, f64::INFINITY, |range| range.ids().count())
    };
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        count(&app, PageScope::Overall, original.clone())
    );
    let revised_block = PacketFilterSet::from_rows(vec![vec![condition("TCP")]]).unwrap();
    let revised =
        packet_filter_ui::replace_track_filter_group(&original, 1, &revised_block).unwrap();
    let name = app.custom_track(child).unwrap().display_name();
    app.update_custom_track(child, name.clone(), revised.clone());
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(2)));
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        0
    );
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        count(&app, PageScope::Overall, revised.clone())
    );
    assert_eq!(app.custom_track(parent).unwrap().filter, base);
    let removed =
        packet_filter_ui::replace_track_filter_group(&revised, 1, &PacketFilterSet::default())
            .unwrap();
    app.update_custom_track(child, name.clone(), removed.clone());
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(2)));
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        count(&app, PageScope::Overall, base.clone())
    );
    assert!(count(&app, PageScope::Custom(child), PacketFilterSet::default()) > 0);
    app.apply_packet_filters(facets.clone());
    app.pin_applied_filter().unwrap();
    let nested = app.custom_tracks.last().unwrap().id;
    app.set_scope(TrackScope::Overall);
    app.choose_custom_track(nested);
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.custom_track(child).unwrap().filter, removed);
    assert_eq!(
        app.custom_track(nested).unwrap().filter,
        removed.intersect(&facets)
    );
    let temporary = PacketFilterSet::from_rows(vec![vec![condition("ICMP")]]).unwrap();
    app.apply_packet_filters(temporary.clone());
    app.set_scope(TrackScope::Overall);
    app.choose_custom_track(parent);
    assert_eq!(
        app.packet_filters, temporary,
        "unrelated temporary conditions survive a scope change"
    );
    let mut prefs = workbench_preferences::WorkbenchPreferences::default();
    prefs.rules.push(workbench_preferences::SavedRule {
        name,
        filter: revised.clone(),
        visible: true,
        pin_to_status_bar: true,
        scope: workbench_preferences::RuleScope::Portable,
        auto_named: Some(false),
    });
    let decoded =
        workbench_preferences::decode(&workbench_preferences::encode(&prefs).unwrap()).unwrap();
    assert_eq!(decoded.rules[0].filter, revised);
}

#[test]
fn pin_applied_filter_is_one_step_scoped_stable_and_deduplicated() {
    use egui::PointerButton;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx.style_mut(|style| style.animation_time = 0.0);
    let mut app = test_app();
    app.load(
        source::from_capture(
            protocol_analyzer_core::Capture::from_bytes(
                include_bytes!("../../../fixtures/coursework_attribution.pcapng").to_vec(),
            )
            .unwrap(),
        ),
        "fixture".into(),
    );
    app.initial_placement_pending = false;
    app.selection = Some((0.0, 4.0));
    app.selected = None;
    let old_filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("UDP".into()),
    }]])
    .unwrap();
    let old_id = app.add_custom_track("原有轨".into(), old_filter.clone());
    app.track_scope = TrackScope::Custom(old_id);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "钉选监控" => {
                let full = Rect::from_min_size(text.pos, text.galley.size());
                assert!(
                    shape.clip_rect.contains_rect(full),
                    "button text must not be clipped"
                );
                Some(full.center())
            }
            _ => None,
        })
    };
    let initial = render(&mut app, vec![]);
    assert!(
        center(&initial).is_none(),
        "the shared bar has no track action until a filter is active"
    );
    assert!(app.pin_applied_filter().is_none());
    assert_eq!(
        app.custom_tracks.len(),
        1,
        "empty filter cannot create a track"
    );
    let condition = |relation, name: &str| FilterCondition {
        relation,
        predicate: FilterPredicate::Protocol(name.into()),
    };
    let rule = PacketFilterSet::from_rows(vec![
        vec![condition(FilterRelation::Is, "TCP")],
        vec![
            condition(FilterRelation::IsNot, "UDP"),
            condition(FilterRelation::Is, "ICMP"),
        ],
    ])
    .unwrap();
    app.apply_packet_filters(rule.clone());
    let ready = render(&mut app, vec![]);
    let point = center(&ready).expect("applied condition exposes pin action");
    let prior_selection = app.selection;
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, false),
    );
    render(&mut app, vec![]);
    let created = render(&mut app, vec![]);
    assert_eq!(app.custom_tracks.len(), 2);
    let new_id = app.custom_tracks[1].id;
    let combined = old_filter.intersect(&rule);
    assert_eq!(app.custom_tracks[1].filter, combined);
    assert_eq!(app.custom_tracks[0].filter, old_filter);
    assert!(app.track_scope == TrackScope::Custom(old_id));
    assert_eq!(app.selection, prior_selection);
    assert_eq!(app.packet_filters, rule);
    assert!(app.timeline_tracks_expanded);
    let point = center(&created).expect("pin remains available after creation");
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, false),
    );
    assert_eq!(
        app.custom_tracks.len(),
        2,
        "same applied rule reuses the existing track"
    );
    assert!(app.status.starts_with("已有轨道"));
    app.session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1));
    let ids = |scope, filter| {
        let query = FrameQuery {
            section: app.session.active_section,
            scope,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter,
        };
        app.session
            .with_frame_range(&query, 0.0, f64::INFINITY, |range| {
                range.ids().collect::<Vec<_>>()
            })
    };
    let expected = ids(PageScope::Overall, combined.clone());
    assert!(
        expected.is_empty(),
        "contradictory composed conditions make a valid empty lane"
    );
    assert_eq!(
        ids(PageScope::Custom(new_id), PacketFilterSet::default()),
        expected
    );
    app.apply_packet_filters(PacketFilterSet::default());
    assert_eq!(
        app.custom_track(new_id).unwrap().filter,
        combined,
        "track owns an independent rule snapshot"
    );
    app.set_custom_track_visible(new_id, false);
    app.apply_packet_filters(rule.clone());
    let ready = render(&mut app, vec![]);
    let point = center(&ready).expect("applied condition exposes pin action");
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, false),
    );
    assert_eq!(app.custom_tracks.len(), 2);
    assert!(app.custom_track(new_id).unwrap().visible);
    assert!(app.status.starts_with("已恢复轨道"));
    assert!(app.track_scope == TrackScope::Custom(old_id));
    assert_eq!(app.selection, prior_selection);
}

#[test]
fn track_management_has_one_create_path_and_explicit_lifecycle_actions() {
    use egui::{Event, Key, Modifiers, PointerButton};
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    app.selected = None;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events: Vec<Event>| {
        let modifiers = events
            .iter()
            .find_map(|event| match event {
                Event::Key { modifiers, .. } => Some(*modifiers),
                _ => None,
            })
            .unwrap_or_default();
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                modifiers,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    let initial = render(&mut app, vec![]);
    macro_rules! click {
        ($output:expr, $label:expr) => {{
            let point = center($output, $label);
            render(
                &mut app,
                timeline_pointer(point, PointerButton::Primary, true),
            );
            render(
                &mut app,
                timeline_pointer(point, PointerButton::Primary, false),
            );
            render(&mut app, vec![])
        }};
    }
    let empty = click!(&initial, "轨道管理");
    center(&empty, "还没有自定义轨道");
    assert!(!empty.shapes.iter().any(
        |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "新增轨道")
    ));
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    }]])
    .unwrap();
    let id = app.add_custom_track("实验轨".into(), filter.clone());
    let populated = render(&mut app, vec![]);
    let hidden = click!(&populated, "轨道");
    assert!(!app.custom_track(id).unwrap().visible);
    center(&hidden, "（已隐藏）实验轨");
    let visible = click!(&hidden, "轨道");
    assert!(app.custom_track(id).unwrap().visible);
    let editor = click!(&visible, "编辑");
    center(&editor, "应用");
    click!(&editor, "实验轨");
    let select_all = || Event::Key {
        key: Key::A,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::COMMAND,
    };
    render(&mut app, vec![select_all(), Event::Text("取消名".into())]);
    render(
        &mut app,
        vec![Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }],
    );
    let cancelled = render(&mut app, vec![]);
    assert_eq!(app.custom_track(id).unwrap().filter, filter);
    assert_eq!(app.custom_track(id).unwrap().display_name(), "实验轨");
    let editor = click!(&cancelled, "编辑");
    click!(&editor, "取消名");
    let renamed = render(&mut app, vec![select_all(), Event::Text("更名轨".into())]);
    let applied = click!(&renamed, "应用");
    assert_eq!(app.custom_track(id).unwrap().filter, filter);
    assert_eq!(app.custom_track(id).unwrap().display_name(), "更名轨");
    click!(&applied, "删除");
    assert!(app.custom_track(id).is_none());
}

#[test]
fn long_track_name_keeps_management_actions_accessible_in_narrow_window() {
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    }]])
    .unwrap();
    let id = app.add_custom_track("这是一个很长的轨道名称".repeat(100), filter);
    app.show_custom_tracks = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut out = None;
    for _ in 0..3 {
        out = Some(ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        ));
    }
    let out = out.unwrap();
    let name = out
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text().starts_with("这是一个") && text.pos.x > 60.0 =>
            {
                Some(text)
            }
            _ => None,
        })
        .next()
        .expect("management name");
    assert!(name.galley.size().y < 25.0, "name must stay on one line");
    for wanted in ["轨道", "状态栏", "编辑", "删除"] {
        let rect = out
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => Some(
                    Rect::from_min_size(text.pos, text.galley.size()).intersect(shape.clip_rect),
                ),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {wanted}"));
        assert!(
            rect.is_positive() && rect.right() <= 780.0 && rect.bottom() <= 560.0,
            "{wanted} must remain visible: {rect:?}"
        );
    }
    let hide = out
        .shapes
        .iter()
        .rev()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "轨道" => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .unwrap();
    for pressed in [true, false] {
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events: timeline_pointer(hide, egui::PointerButton::Primary, pressed),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
    }
    assert!(!app.custom_track(id).unwrap().visible);
    let hidden_output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(hidden_output
        .shapes
        .iter()
        .any(|shape| matches!(&shape.shape,
        egui::Shape::Text(text) if text.galley.text().starts_with("（已隐藏）这是一个"))));
}

#[test]
fn common_workbench_local_and_remote_mirror_share_render_filter_and_frame_details() {
    use egui::{Event, Modifiers, PointerButton};
    use protocol_analyzer_core::{Capture, Knowledge, Observation, StopReason};
    use serde_json::json;
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let capture = Capture::open(&path).unwrap();
    assert_eq!(capture.packets.len(), 7);
    let first = capture
        .packets
        .iter()
        .filter_map(|p| p.timestamp_ns)
        .min()
        .unwrap();
    let last = capture
        .packets
        .iter()
        .filter_map(|p| p.timestamp_ns)
        .max()
        .unwrap();
    let status = json!({"session_id":"mirror-ab-test","interface":"fixture","packets":"7",
        "first_ns":first.to_string(),"last_ns":last.to_string(),"state":"stopped"});
    let mut control = crate::remote::Remote::test_range_source(status, None).unwrap();
    control.open = false;
    let identity = control.selected_source().unwrap().0;
    let observations = capture
        .packets
        .iter()
        .map(|p| Observation {
            timestamp_ticks: p.timestamp_ticks,
            ticks_per_second: p.ticks_per_second,
            timestamp_offset_seconds: p.timestamp_offset_seconds,
            interface_id: p.interface_id,
            section: p.section,
            linktype: p.linktype,
            original_len: p.original_len,
            data: p.data.clone(),
        })
        .collect();
    let mut mirror = Session::new_live_indexed(identity.metadata()).unwrap();
    mirror.append_live(observations).unwrap();
    mirror.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Unknown,
        Knowledge::Unknown,
    );
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.local.initial_placement_pending = false;
    app.remote_mut().initial_placement_pending = false;
    app.local.load_file(source::open(&path).unwrap(), path);
    app.remote_mut().load_source(
        mirror,
        "远端镜像已完成".into(),
        ViewedSource::Remote("fixture".into()),
    );
    app.local.remote = control;
    app.identity = Some(identity);
    app.source_ready = true;
    app.finished = Some((7, true));
    app.finished_status = Some("远端镜像已完成".into());
    app.remote_mut().remote_complete = true;
    let mut frame = eframe::Frame::_new_kittest();
    fn run(
        ctx: &egui::Context,
        app: &mut SharedAnalyzer,
        frame: &mut eframe::Frame,
        events: Vec<Event>,
    ) -> egui::FullOutput {
        ctx.run(
            egui::RawInput {
                time: Some(ctx.input(|i| i.time) + 0.1),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, frame),
        )
    }
    fn click(
        ctx: &egui::Context,
        app: &mut SharedAnalyzer,
        frame: &mut eframe::Frame,
        label: &str,
    ) {
        let output = run(ctx, app, frame, Vec::new());
        let point = output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    let rect = text
                        .galley
                        .rect
                        .translate(text.pos.to_vec2())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible {label}"));
        let pointer = |pressed| Event::PointerButton {
            pos: point,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let _ = run(ctx, app, frame, vec![Event::PointerMoved(point)]);
        let _ = run(ctx, app, frame, vec![pointer(true)]);
        let _ = run(ctx, app, frame, vec![pointer(false)]);
    }
    fn filter_and_open(
        ctx: &egui::Context,
        app: &mut SharedAnalyzer,
        frame: &mut eframe::Frame,
        remote: bool,
    ) -> Vec<u8> {
        let output = run(ctx, app, frame, Vec::new());
        for label in ["时间轴", "总览", "筛选"] {
            assert!(output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == label)), "missing common workbench control {label}");
        }
        click(ctx, app, frame, "筛选");
        click(ctx, app, frame, "高级筛选…");
        let _ = run(ctx, app, frame, vec![Event::Text("icmp".into())]);
        click(ctx, app, frame, "应用");
        let active = if remote {
            app.remote_mut()
        } else {
            &mut app.local
        };
        assert_eq!(active.filtered_page(0, 20), vec![2, 3, 4, 5]);
        assert!(active.packet_filters.conditions().iter().any(
            |c| matches!(&c.predicate, FilterPredicate::TextContains(text) if text == "icmp")
        ));
        assert_eq!(active.workbench_frame_counts(), (Some(4),Some(active.packet_list_total)));
        click(ctx, app, frame,"报文");
        let _ = run(ctx, app, frame, Vec::new());
        click(ctx, app, frame, "#3");
        let active = if remote {
            app.remote_mut()
        } else {
            &mut app.local
        };
        assert_eq!(active.selected, Some(2));
        active.refresh_detail_snapshot();
        let detail = active
            .detail_snapshot
            .as_ref()
            .expect("same Inspector snapshot");
        assert_eq!(detail.index, 2);
        assert!(!detail.fields.as_ref().unwrap().is_empty());
        detail.raw.as_ref().unwrap().clone()
    }
    let local_raw = filter_and_open(&ctx, &mut app, &mut frame, false);
    click(&ctx, &mut app, &mut frame, "远端");
    let _ = run(&ctx, &mut app, &mut frame, Vec::new());
    assert!(app.feed.is_none());
    assert!(
        app.remote_mut().packet_filters.is_empty(),
        "source filters must stay independent"
    );
    let remote_raw = filter_and_open(&ctx, &mut app, &mut frame, true);
    assert_eq!(remote_raw, local_raw);
    assert_eq!(remote_raw, capture.packets[2].data);
    click(&ctx, &mut app, &mut frame, "本机");
    let _ = run(&ctx, &mut app, &mut frame, Vec::new());
    assert_eq!(app.local.filtered_page(0, 20), vec![2, 3, 4, 5]);
}

#[test]
fn range_capable_remote_defaults_to_shared_analyzer_while_hidden() {
    use serde_json::json;
    let status = json!({"session_id":"common-renderer-test","interface":"fixture","packets":"100",
        "first_ns":"1000000000","last_ns":"101000000000","state":"stopped"});
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    let mut source = crate::remote::Remote::test_range_source(status, None).unwrap();
    // A hidden source does not launch a reader, keeping this test offline.
    source.open = false;
    app.local.remote = source;
    app.sync_remote(&ctx);
    assert!(app.feed.is_none());
    assert!(app.remote_mut().session.packets.is_empty());
    assert!(app.remote_mut().status.contains("正在读取远端帧"));
    assert!(!app.remote_mut().remote_complete);
}

#[test]
fn remote_footer_shares_controls_and_banner_exposes_only_valid_recovery() {
    use serde_json::json;
    let ctx = timeline_test_context();
    let mut app = test_app();
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1440.0, 700.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.workspace_header(ctx, false);
                egui::CentralPanel::default().show(ctx, |_| {});
            },
        )
    };
    let label = |output: &egui::FullOutput, text: &str| visible_text(output, |s| s == text);
    for text in ["离线查看", "质量摘要", "快捷键"] {
        assert!(label(&render(&mut app, vec![]), text).is_some(), "{text}");
    }
    app.remote = crate::remote::Remote::test_range_source(
        json!({
            "session_id": "selected", "interface": "eth0", "packets": 100, "state": "stopped"
        }),
        None,
    )
    .unwrap();
    app.remote.set_test_background_recording(json!({
        "session_id": "background", "interface": "eth1", "state": "running"
    }));
    app.remote_header_only = true;
    app.remote_feed_error = Some(RemoteFeedError::Retryable("读取超时".into()));
    let remote = render(&mut app, vec![]);
    for text in ["远端已连接", "质量摘要", "快捷键", "重试读取"] {
        assert!(label(&remote, text).is_some(), "{text}");
    }
    assert!(label(&remote, "点左上角的会话名称，重新加载会话").is_none());
    let click = |app: &mut Analyzer, rect: Rect| {
        let pos = rect.center();
        render(
            app,
            timeline_pointer(pos, egui::PointerButton::Primary, true),
        );
        render(
            app,
            timeline_pointer(pos, egui::PointerButton::Primary, false),
        )
    };
    click(&mut app, label(&remote, "远端已连接").unwrap());
    let source = render(&mut app, vec![]);
    for text in [
        "所选会话 selected · 已停止 · 已提交 100 帧 · 仅读取报文头",
        "后台录制 background · 录制中 · 已提交帧数未知",
    ] {
        assert!(label(&source, text).is_some(), "{text}");
    }
    click(&mut app, label(&remote, "远端已连接").unwrap());
    click(&mut app, label(&remote, "质量摘要").unwrap());
    let quality = render(&mut app, vec![]);
    assert!(label(&quality, "内核丢包  未知").is_some());
    click(&mut app, label(&remote, "质量摘要").unwrap());
    click(&mut app, label(&remote, "重试读取").unwrap());
    assert_eq!(
        ctx.data_mut(|d| d.remove_temp::<bool>(egui::Id::new("remote-retry"))),
        Some(true)
    );
    assert_eq!(
        ctx.data_mut(|d| d.remove_temp::<bool>(egui::Id::new("remote-reload"))),
        None
    );

    app.remote_feed_error = Some(RemoteFeedError::RequiresReload("远端会话已替换".into()));
    let blocked = render(&mut app, vec![]);
    assert!(label(&blocked, "重试读取").is_none());
    assert!(label(&blocked, "点左上角的会话名称，重新加载会话").is_some());
}

#[test]
fn remote_feed_reconnect_and_retry_preserve_the_view_and_reject_rollback() {
    let source = |count: u64| {
        crate::remote::Remote::test_range_source(
            serde_json::json!({"session_id":"reconnect", "generation":"same", "interface":"eth0", "packets":count, "state":"running"}),
            None,
        )
        .unwrap()
    };
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    let checkpoint = 501;
    app.local.remote = source(checkpoint);
    app.local.remote.disconnect_now();
    app.sync_remote(&ctx);
    let remote = app.remote_mut();
    let capture = source::sample();
    let raw = capture.raw(0).unwrap();
    remote.load(capture, String::new());
    remote.remote_base_offset = checkpoint - remote.session.packets.len() as u64;
    remote.selected = Some(0);
    remote.selection = Some((0.0, 0.1));
    remote.view = (0.0, 0.5);
    remote.follow_live = false;
    let generation = remote.session_generation;

    app.feed_error = Some(RemoteFeedError::Retryable("SSH disconnected".into()));
    app.local.remote = source(checkpoint);
    app.sync_remote(&ctx);
    assert!(app.feed.is_some() && app.feed_error.is_none());

    app.feed = None;
    app.feed_error = Some(RemoteFeedError::Retryable("query timed out".into()));
    let retry = || ctx.data_mut(|data| data.insert_temp(egui::Id::new("remote-retry"), true));
    retry();
    app.sync_remote(&ctx);
    assert!(app.feed.is_some() && app.feed_error.is_none());

    app.local.remote.disconnect_now();
    app.sync_remote(&ctx);
    app.local.remote = source(checkpoint - 1);
    app.sync_remote(&ctx);
    assert!(matches!(
        app.feed_error,
        Some(RemoteFeedError::RequiresReload(_))
    ));
    app.local.remote = source(checkpoint);
    retry();
    app.sync_remote(&ctx);
    assert!(app.feed.is_none());

    let remote = app.remote_mut();
    assert_eq!(remote.session_generation, generation);
    assert_eq!(remote.session.raw(0).unwrap(), raw);
    assert_eq!(remote.remote_committed_end(), checkpoint);
    assert_eq!(remote.selection, Some((0.0, 0.1)));
    assert_eq!(remote.selected, Some(0));
    assert_eq!(remote.view, (0.0, 0.5));
}

#[test]
fn startup_capture_loads_after_window_update_and_handles_errors_and_stale_results() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let mut frame = eframe::Frame::_new_kittest();
    app.initial_placement_pending = false;
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let wait_open = |app: &mut Analyzer| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.open_rx.is_some() && Instant::now() < deadline {
            app.poll_open(&ctx);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(app.open_rx.is_none(), "startup open worker did not finish");
    };
    app.start_startup_capture(["--remote-preview-v4".into()], &ctx);
    assert!(
        app.open_rx.is_none(),
        "preview flag alone must not open a file"
    );

    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = mpsc::sync_channel(1);
    app.open_test_gate = Some((ready_tx, resume_rx));
    let previous_generation = app.session_generation;
    app.start_startup_capture(
        [
            "--remote-preview-v4".into(),
            fixture.clone().into_os_string(),
        ],
        &ctx,
    );
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(app.open_rx.is_some());
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(
        !output.shapes.is_empty(),
        "window must render while the open worker is blocked"
    );
    assert!(app.open_rx.is_some());
    assert_eq!(app.session_generation, previous_generation);
    resume_tx.send(()).unwrap();
    wait_open(&mut app);
    assert_eq!(app.session_generation, previous_generation.wrapping_add(2));
    assert_eq!(app.session.packets.len(), 7);
    assert!(matches!(&app.viewed_source, ViewedSource::File(path) if path == &fixture));
    assert!(app.open_issue.is_none());

    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = mpsc::sync_channel(1);
    app.open_test_gate = Some((ready_tx, resume_rx));
    app.start_startup_capture([fixture.clone().into_os_string()], &ctx);
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    app.load(source::sample(), "用户已切换会话".into());
    let replacement_generation = app.session_generation;
    resume_tx.send(()).unwrap();
    wait_open(&mut app);
    assert_eq!(app.session_generation, replacement_generation);
    assert_eq!(app.session.packets.len(), 180);
    assert_eq!(app.status, "用户已切换会话");

    let missing = std::env::temp_dir().join(format!(
        "pa-startup-open-missing-{}-{}.pcap",
        std::process::id(),
        previous_generation
    ));
    assert!(!missing.exists());
    app.start_startup_capture([missing.clone().into_os_string()], &ctx);
    wait_open(&mut app);
    assert_eq!(app.session_generation, replacement_generation);
    assert_eq!(app.session.packets.len(), 180);
    assert!(app
        .open_issue
        .as_ref()
        .is_some_and(|issue| issue.path == missing));
    assert!(app.status.contains("无法打开"));
}

#[test]
fn opening_waits_without_repaint_polling_and_worker_wakes_on_result_or_panic() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let ctx = egui::Context::default();
    let wakes = Arc::new(AtomicUsize::new(0));
    let count = wakes.clone();
    ctx.set_request_repaint_callback(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let mut app = test_app();
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    app.open_rx = Some(receive);
    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }
    wakes.store(0, Ordering::SeqCst);
    for _ in 0..100 {
        let _ = ctx.run(Default::default(), |ctx| app.poll_open(ctx));
    }
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        0,
        "empty open queue must not schedule repeated frames"
    );
    let baseline = egui::Context::default();
    let baseline_wakes = Arc::new(AtomicUsize::new(0));
    let baseline_count = baseline_wakes.clone();
    baseline.set_request_repaint_callback(move |_| {
        baseline_count.fetch_add(1, Ordering::SeqCst);
    });
    for _ in 0..3 {
        let _ = baseline.run(Default::default(), |_| {});
    }
    baseline_wakes.store(0, Ordering::SeqCst);
    for _ in 0..100 {
        let _ = baseline.run(Default::default(), |ctx| request_paced_repaint(ctx, 33));
    }
    eprintln!(
        "100 empty-queue UI passes: old timer callbacks={} new callbacks={}",
        baseline_wakes.load(Ordering::SeqCst),
        wakes.load(Ordering::SeqCst)
    );
    assert!(baseline_wakes.load(Ordering::SeqCst) > 0);
    let worker_ctx = ctx.clone();
    let generation = app.session_generation;
    std::thread::spawn(move || {
        let sender = WakeOnWorkerExit {
            sender: Some(send),
            wake: worker_ctx,
        };
        sender
            .sender
            .as_ref()
            .unwrap()
            .send((
                generation,
                PathBuf::from("sample"),
                OpenKind::Capture,
                Ok(OpenedData::Capture(Box::new(source::sample()))),
            ))
            .unwrap();
    })
    .join()
    .unwrap();
    assert!(
        wakes.load(Ordering::SeqCst) > 0,
        "completed worker wakes the UI"
    );
    app.poll_open(&ctx);
    assert!(app.open_rx.is_none());
    assert!(app.status.contains("已打开抓包文件"));
    assert!(matches!(&app.viewed_source, ViewedSource::File(path) if path == Path::new("sample")));

    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }
    wakes.store(0, Ordering::SeqCst);

    let (send, receive) = std::sync::mpsc::sync_channel::<OpenReply>(1);
    app.open_rx = Some(receive);
    let worker_ctx = ctx.clone();
    let result = std::thread::spawn(move || {
        let _sender = WakeOnWorkerExit {
            sender: Some(send),
            wake: worker_ctx,
        };
        panic!("simulated open worker failure");
    })
    .join();
    assert!(result.is_err());
    assert!(
        wakes.load(Ordering::SeqCst) > 0,
        "panicking worker wakes the UI after disconnecting"
    );
    app.poll_open(&ctx);
    assert!(app.open_rx.is_none());
    assert!(app.status.contains("后台任务意外结束"));
}

#[test]
fn document_toolbar_keeps_one_row_at_compact_width_and_preserves_point_geometry() {
    for (width, pixels) in [
        (780.0 / 1.3, 1.0),
        (780.0, 1.0),
        (780.0, 2.0),
        (1120.0, 1.0),
        (1140.0, 2.0),
        (1440.0, 1.0),
        (1440.0, 2.0),
    ] {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let mut app = test_app();
        app.load_file(source::sample(), PathBuf::from("test.pcapng"));
        app.capture.interface = "en0".into();
        let input = || {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 560.0))),
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(pixels);
            input
        };
        let _ = ctx.run(input(), |ctx| {
            app.workspace_header(ctx, false);
        });
        let output = ctx.run(input(), |ctx| {
            app.workspace_header(ctx, false);
        });
        let rect = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| {
                    let egui::Shape::Text(text) = &shape.shape else {
                        return None;
                    };
                    let r = text.galley.rect.translate(text.pos.to_vec2());
                    (text.galley.text() == wanted
                        && !text.galley.elided
                        && shape.clip_rect.expand(0.6).contains_rect(r))
                    .then_some(r)
                })
                .unwrap_or_else(|| panic!("missing {wanted} at {width} / {pixels}"))
        };
        let doc = rect("test.pcapng");
        assert!(output.shapes.iter().all(|item| !matches!(
            &item.shape, egui::Shape::Text(t) if matches!(t.galley.text(), "文件" | "抓包文件")
        )));
        let record = rect("开始采集");
        let settings = rect("设置");
        assert!(doc.left() > 0.0 && doc.left() < 48.0);
        assert!(
            record.left() > doc.right()
                && record.right() < settings.left()
                && settings.right() < width
        );
        assert!((doc.center().y - record.center().y).abs() < 3.0);
        assert!((settings.center().y - record.center().y).abs() < 3.0);
    }
}

#[test]
fn remote_listen_action_fits_compact_header_without_starting_capture() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    crate::platform::configure_fonts(
        &eframe::CreationContext::_new_kittest(ctx.clone()),
        &mut style,
    );
    ctx.set_style(style);
    let mut app = test_app();
    app.remote = crate::remote::Remote::test_range_source(
        serde_json::json!({"session_id":"fixture-1","interface":"en0","state":"stopped","packets":0}),
        None,
    ).unwrap();
    app.remote.open = true;
    app.workspace_remote = true;
    let width = 780.0 / 1.3;
    let input = || egui::RawInput {
        screen_rect: Some(Rect::from_min_size(
            Pos2::ZERO,
            Vec2::new(width, 560.0 / 1.3),
        )),
        ..Default::default()
    };
    let _ = ctx.run(input(), |ctx| {
        app.workspace_header(ctx, false);
    });
    let output = ctx.run(input(), |ctx| {
        app.workspace_header(ctx, false);
    });
    let rect = |wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                let rect = text.galley.rect.translate(text.pos.to_vec2());
                (text.galley.text() == wanted
                    && !text.galley.elided
                    && shape.clip_rect.expand(0.6).contains_rect(rect))
                .then_some(rect)
            })
            .unwrap_or_else(|| panic!("missing or clipped {wanted} in compact remote header"))
    };
    let file = rect("remote-host · en0");
    let listen = rect("开始监听");
    let local = rect("本机");
    let remote = rect("远端");
    let settings = rect("设置");
    assert!(file.right() < listen.left());
    assert!(listen.right() < local.left());
    assert!(local.right() < remote.left() && remote.right() < settings.left());
    assert!(settings.right() < width);
    assert!((file.center().y - listen.center().y).abs() < 3.0);
    assert!((settings.center().y - listen.center().y).abs() < 3.0);
    assert!(!app.capture_busy());
    assert_eq!(app.remote.selected_source_state(),Some("stopped"));
}

#[test]
fn document_menu_shortcut_and_missing_interface_use_guarded_actions() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.unsaved = true;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 430.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.workspace_header(ctx, false);
            },
        )
    };
    let control = |out: &egui::FullOutput, label: &str| {
        out.shapes.iter().find_map(|shape| {
            let egui::Shape::Text(text) = &shape.shape else {
                return None;
            };
            let rect = Rect::from_min_size(text.pos, text.galley.size());
            (text.galley.text() == label && shape.clip_rect.expand(1.0).contains_rect(rect))
                .then_some(rect.center())
        })
    };
    let _ = render(&mut app, vec![]);
    let header = render(&mut app, vec![]);
    let file = control(&header, "测试数据").unwrap();
    let click = |app: &mut Analyzer, point| {
        let _ = render(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, true),
        );
        let _ = render(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, false),
        );
        render(app, vec![])
    };
    let menu = click(&mut app, file);
    for name in [
        "打开抓包文件…",
        "打开索引会话…",
        "恢复索引缓存…",
        "另存抓包…",
        "课程样例（7 帧）",
        "演示数据",
    ] {
        assert!(
            control(&menu, name).is_some(),
            "missing file command {name}"
        );
    }
    assert!(control(&menu, "另存索引会话…").is_none());
    // The unsaved decision intercepts the actual open action before any native dialog.
    let _ = click(&mut app, control(&menu, "打开抓包文件…").unwrap());
    assert!(matches!(app.pending, Some(Action::Open)));
    app.pending = None;
    let key = || egui::Event::Key {
        key: egui::Key::O,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    };
    app.prepare_outstanding = 1;
    let _ = render(&mut app, vec![key()]);
    assert!(
        app.pending.is_none(),
        "busy capture cannot open another source"
    );
    app.prepare_outstanding = 0;
    let _ = render(&mut app, vec![key()]);
    assert!(matches!(app.pending, Some(Action::Open)));
    app.pending = None;
    #[cfg(target_os = "macos")]
    {
        app.capture.interface.clear();
        let out = render(&mut app, vec![]);
        let start = control(&out, "开始采集").unwrap();
        let _ = render(
            &mut app,
            timeline_pointer(start, egui::PointerButton::Primary, true),
        );
        let _ = render(
            &mut app,
            timeline_pointer(start, egui::PointerButton::Primary, false),
        );
        assert!(app.show_settings && app.pending.is_none());
        assert!(
            ctx.data(|d| d.get_temp::<settings::Topic>(egui::Id::new("settings-topic")))
                == Some(settings::Topic::Recording)
        );
    }
}

#[test]
fn current_track_visibility_and_new_session_defaults_are_independent() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let pref_id = egui::Id::new("workbench-preferences");
    ctx.data_mut(|d| {
        d.insert_temp(
            pref_id,
            WorkbenchPreferenceState {
                value: Default::default(),
                writable: false,
            },
        )
    });
    let draw = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(700.0, 700.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline_settings(ui));
            },
        )
    };
    let _ = draw(&mut app, vec![]);
    let view = draw(&mut app, vec![]);
    let mut choices: Vec<_> = view
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "应用汇总" => {
                Some(text.galley.rect.translate(text.pos.to_vec2()).center())
            }
            _ => None,
        })
        .collect();
    choices.sort_by(|a, b| a.y.total_cmp(&b.y));
    assert_eq!(choices.len(), 2);
    let click = |app: &mut Analyzer, point| {
        let _ = draw(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, true),
        );
        let _ = draw(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, false),
        );
    };
    app.track_scope = TrackScope::RecordedName(8, "owned".into());
    click(&mut app, choices[1]); // future sessions only
    assert_eq!(app.session_track_visibility(&ctx), (true, true));
    assert!(matches!(app.track_scope, TrackScope::RecordedName(_, _)));
    click(&mut app, choices[0]); // hide the active track in this session
    assert_eq!(app.session_track_visibility(&ctx), (false, true));
    assert!(matches!(app.track_scope, TrackScope::Overall));
    click(&mut app, choices[0]);
    assert_eq!(app.session_track_visibility(&ctx), (true, true));
    app.load(source::sample(), "next".into());
    assert_eq!(app.session_track_visibility(&ctx), (false, true));
}

#[test]
fn zoom_controls_and_timeline_fit_compact_high_scale_pane() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    platform::configure_fonts(
        &eframe::CreationContext::_new_kittest(ctx.clone()),
        &mut style,
    );
    theme::install_numeric_font(&ctx);
    ctx.set_style(style);
    ctx.set_zoom_factor(1.3);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let mut app = test_app();
    app.load_file(source::open(&fixture).unwrap(), fixture);
    let mut right_edge = 0.0_f32;
    let mut chart_width = 0.0_f32;
    let mut clip_width = 0.0_f32;
    let mut input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 430.0))),
        ..Default::default()
    };
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .native_pixels_per_point = Some(2.0);
    let mut render = || {
        ctx.run(input.clone(), |ctx| {
            let pane = egui::Frame::new().inner_margin(egui::Margin::same(12));
            egui::SidePanel::right("compact-zoom-results")
                .exact_width(600.0 * 0.382)
                .resizable(false)
                .frame(pane)
                .show(ctx, |ui| {
                    right_edge = ui.max_rect().left() - 12.0;
                });
            egui::CentralPanel::default().frame(pane).show(ctx, |ui| {
                app.timeline_controls(ui);
                chart_width = ui.available_width();
                clip_width = ui.clip_rect().right() - ui.min_rect().left();
                app.timeline(ui, true);
                app.timeline(ui, false);
            });
        })
    };
    let _ = render();
    let output = render();
    for wanted in ["−", "+"] {
        let (bounds, clip) = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => Some((
                    text.galley.rect.translate(text.pos.to_vec2()),
                    shape.clip_rect,
                )),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing zoom control {wanted}"));
        assert!(
            clip.expand(0.6).contains_rect(bounds) && bounds.right() <= right_edge,
            "zoom control {wanted} is clipped: {bounds:?}, clip {clip:?}, pane {right_edge}"
        );
    }
    assert!(
        chart_width <= clip_width + 0.6,
        "chart width {chart_width} exceeds clip width {clip_width}"
    );
    assert!((ctx.pixels_per_point() - 2.6).abs() < 0.001);
}

#[test]
fn workbench_control_rows_use_aligned_type_at_compact_and_wide_sizes() {
    for (width, height) in [(780.0, 560.0), (1440.0, 900.0)] {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        theme::install_numeric_font(&ctx);
        ctx.set_style(style);

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let mut app = test_app();
        app.load_file(source::open(&fixture).unwrap(), fixture);
        app.timeline_tracks_expanded = true;
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    app.workspace_header(ctx, false);
                    app.show_workbench_timeline(ctx);
                    app.show_workspace_navigation(ctx);
                },
            )
        };
        let _ = render(&mut app, Vec::new());
        let output = render(&mut app, Vec::new());
        let label = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| {
                    let egui::Shape::Text(text) = &shape.shape else {
                        return None;
                    };
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    (text.galley.text() == wanted
                        && !text.galley.elided
                        && shape.clip_rect.expand(0.6).contains_rect(bounds))
                    .then(|| (bounds, text.galley.job.sections[0].format.font_id.size))
                })
                .unwrap_or_else(|| panic!("missing visible label {wanted} at {width} pt"))
        };
        let (file, _) = label("coursework_attribution.pcapng");
        let (record, _) = label("开始采集");
        let (settings, _) = label("设置");
        let (minus, minus_size) = label("−");
        let (plus, plus_size) = label("+");
        let (replay, replay_size) = label("回放");
        let (packets, packets_size) = label("拓扑");
        let (tracks, tracks_size) = label("轨道管理");
        let (create, create_size) = label("＋ 新建轨道");
        for (name, size) in [
            ("zoom out", minus_size),
            ("zoom in", plus_size),
            ("replay", replay_size),
        ] {
            assert_eq!(size, theme::CONTROL_TEXT_SIZE, "{name} at {width} pt");
        }
        for (name, size) in [("manage", tracks_size), ("create", create_size)] {
            assert_eq!(size, theme::CAPTION_TEXT_SIZE, "{name} at {width} pt");
        }
        assert!(record.left() > file.right() && settings.left() > record.right());
        for (first, second) in [
            (file, record),
            (file, settings),
            (minus, plus),
            (minus, replay),
            (create, tracks),
        ] {
            assert!(
                (first.center().y - second.center().y).abs() <= 1.0,
                "controls must share a row at {width} pt: {first:?}, {second:?}"
            );
        }
        assert!(tracks.top() > replay.bottom());
        assert!(packets.top() > tracks.bottom());
        assert_eq!(packets_size, theme::CONTROL_TEXT_SIZE);

        let control_frame = |out: &egui::FullOutput, text: Rect, fills: &[Color32]| {
            out.shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(frame)
                        if fills.contains(&frame.fill)
                            && frame.rect.expand(0.5).contains_rect(text)
                            && shape.clip_rect.expand(0.5).contains_rect(frame.rect) =>
                    {
                        Some(frame.rect)
                    }
                    _ => None,
                })
                .min_by(|a, b| a.area().total_cmp(&b.area()))
                .unwrap_or_else(|| panic!("missing button frame around {text:?} at {width} pt"))
        };
        let inactive_fill = ctx.style().visuals.widgets.inactive.weak_bg_fill;
        let inactive = [inactive_fill, theme::PANEL, theme::SELECTION];
        for (name, text, peer) in [("＋ 新建轨道", create, tracks)] {
            let frame = control_frame(&output, text, &[inactive_fill, theme::PANEL]);
            let peer_frame = control_frame(&output, peer, &inactive);
            assert!(
                frame.height() >= theme::COMPACT_HEIGHT - 0.5,
                "{name} {frame:?}"
            );
            assert!((frame.height() - peer_frame.height()).abs() <= 0.5);
            assert!((frame.center().y - peer_frame.center().y).abs() <= 0.5);
            assert!(frame.width() - text.width() >= 11.0);
            eprintln!("{width} pt {name}: {frame:?}; peer: {peer_frame:?}");

            // This point is inside the full button but outside the old thin hit area.
            let edge = Pos2::new(frame.center().x, frame.top() + 2.0);
            for pressed in [true, false] {
                let _ = render(
                    &mut app,
                    timeline_pointer(edge, egui::PointerButton::Primary, pressed),
                );
            }
            let opened = render(&mut app, Vec::new());
            assert!(opened.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Text(t) if t.galley.text() == "留空则按筛选条件自动命名")));
            assert_eq!(control_frame(&opened, text, &[theme::SELECTION]), frame);

            let _ = render(
                &mut app,
                vec![
                    egui::Event::PointerMoved(Pos2::new(width - 1.0, height - 1.0)),
                    egui::Event::Key {
                        key: egui::Key::Escape,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            // Escape returns focus to the opener; clear that focus so its own
            // highlight cannot mask whether the closed popup is still selected.
            ctx.memory_mut(|memory| {
                if let Some(id) = memory.focused() {
                    memory.surrender_focus(id);
                }
            });
            let closed = render(&mut app, Vec::new());
            assert!(!closed.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Text(t) if t.galley.text() == "留空则按筛选条件自动命名")));
            assert_eq!(control_frame(&closed, text, &[inactive_fill, theme::PANEL]), frame);
        }
    }
}

#[test]
fn ordinary_workspace_hides_empty_diagnostics_and_keeps_capture_facts_and_failures_reachable() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    app.load_file(source::open(&fixture).unwrap(), fixture);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.workspace_header(ctx, false);
                egui::CentralPanel::default().show(ctx, |ui| app.evidence_section(ui));
            },
        )
    };
    let at = |out: &egui::FullOutput, label: &str| {
        out.shapes.iter().find_map(|s| {
            let egui::Shape::Text(t) = &s.shape else {
                return None;
            };
            (t.galley.text() == label).then(|| t.galley.rect.translate(t.pos.to_vec2()).center())
        })
    };
    let normal = render(&mut app, vec![]);
    for hidden in [
        "来源与统计",
        "本机链路与证据",
        "高级诊断",
        "打开应用事件…",
        "复制索引缓存路径",
        "已打开抓包文件，共 7 条报文。",
    ] {
        assert!(at(&normal, hidden).is_none(), "{hidden}");
    }
    assert!(at(&normal, "离线查看").is_some());
    let quality = at(&normal, "质量摘要").expect("separate capture quality menu");
    render(
        &mut app,
        timeline_pointer(quality, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(quality, egui::PointerButton::Primary, false),
    );
    let facts = render(&mut app, vec![]);
    assert!(at(&facts, "内核丢包  未知").is_some());
    let expected_truncated = format!("截断报文  {} 条", app.session.capture_quality().truncated);
    assert!(at(&facts, &expected_truncated).is_some());

    app.open_issue = Some(OpenIssue {
        path: PathBuf::from("missing.pcap"),
        kind: OpenKind::Capture,
        message: "文件不存在".into(),
    });
    render(&mut app, vec![]);
    let failed = render(&mut app, vec![]);
    assert!(at(&failed, "打开失败").is_some(), "open issue title");
    assert!(at(&failed, "重试").is_some(), "open issue retry");

    app.retis = Some(journey::RetisReport {
        mode: "file".into(),
        nonce: "diagnostic-test".into(),
        capture_reported_lost: None,
        kernel_reported_lost: None,
        cases: vec![],
    });
    assert!(app.observed_report().is_none());
    app.retis.as_mut().unwrap().kernel_reported_lost = Some(0);
    let report = render(&mut app, vec![]);
    let toggle = at(&report, "内核报告 · 丢包统计").unwrap();
    render(
        &mut app,
        timeline_pointer(toggle, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(toggle, egui::PointerButton::Primary, false),
    );
    let expanded = render(&mut app, vec![]);
    let details = at(&expanded, "查看内核报告").unwrap();
    render(
        &mut app,
        timeline_pointer(details, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(details, egui::PointerButton::Primary, false),
    );
    assert!(app.drawer_open && app.inspector_tab == InspectorTab::Retis);
    let losses = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.inspector(ui));
    });
    assert!(at(&losses, "捕获丢失：未知 · 内核丢失：0").is_some());
    assert!(at(&losses, "标识：diagnostic-test").is_none());

    app.retis = None;
    app.inspector_tab = InspectorTab::Retis;
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    let inspector = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.inspector(ui));
    });
    assert!(at(&inspector, "内核报告").is_none() && at(&inspector, "应用事件").is_none());
    assert!(at(&inspector, "捕获信息").is_some());
}

#[test]
fn connection_pins_are_deduplicated_and_bound_to_the_source_session() {
    use protocol_analyzer_core::{TransportFlowKey, TransportProtocol};
    let mut app = test_app();
    let key = TransportFlowKey {
        vlan: Some(Default::default()),
        section: 0,
        interface: 7,
        protocol: TransportProtocol::Tcp,
        a: "192.0.2.10:443".parse().unwrap(),
        b: "192.0.2.11:50000".parse().unwrap(),
    };
    let id = app.pin_connection_track(key);
    assert_eq!(app.pin_connection_track(key), id);
    assert_eq!(app.custom_tracks.len(), 1);
    assert_eq!(
        app.custom_tracks[0].filter,
        PacketFilterSet::for_transport_flow(key)
    );
    assert_eq!(app.custom_tracks[0].flow_key, Some(key));
    let mut different_interface = key;
    different_interface.interface += 1;
    assert_ne!(app.pin_connection_track(different_interface), id);
    let normal = app.add_custom_track("普通轨道".into(), PacketFilterSet::default());
    app.load(source::sample(), "new session".into());
    assert_eq!(app.custom_tracks.len(), 1);
    assert_eq!(app.custom_tracks[0].id, normal);
    assert!(app.custom_tracks[0].flow_key.is_none());
}

#[test]
fn packet_display_order_keeps_storage_and_replay_order_unchanged() {
    let mut app = test_app();
    app.selection = Some((3.0, 5.0));
    app.rebuild_filter();
    let chronological = app.filtered_page(0, usize::MAX);
    assert!(chronological.len() > 3);
    let mut reversed = chronological.clone();
    reversed.reverse();
    assert_eq!(app.displayed_packet_page(0, usize::MAX, true), reversed);
    assert_eq!(app.displayed_packet_page(1, 2, true), reversed[1..3]);
    assert_eq!(
        app.displayed_packet_page(usize::MAX, 2, true),
        Vec::<usize>::new()
    );
    assert_eq!(
        app.displayed_packet_page(0, usize::MAX, false),
        chronological
    );
    assert_eq!(app.filtered_page(0, usize::MAX), chronological);
}

#[cfg(target_os = "macos")]
#[test]
fn managed_capture_event_pipeline_seals_and_reopens_selected_folder() {
    use crate::recording_staging::{ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy};
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let parent = std::env::temp_dir().join(format!("pa-managed-analyzer-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let config = RecordingStorageConfig {
        selected_parent: parent.clone(),
        retention: RetentionPolicy::default(),
        automatic_retention: false,
    };
    let reserved = config.reserve(ManagedCaptureKind::Bpf).unwrap();
    let id = reserved.id.clone();
    let directory = reserved.directory.clone();
    let mut app = test_app();
    app.managed_reserved = Some(reserved);
    app.capture_index_requested = true;
    let raw = source::sample().raw(0).unwrap();
    app.handle_capture_event(platform::CaptureEvent::Batch {
        source: SourceMetadata {
            backend: "synthetic BPF".into(),
            interface: Some("fixture".into()),
            clock: None,
        },
        observations: vec![Observation {
            timestamp_ticks: Some(42),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw.clone(),
        }],
    });
    app.handle_capture_event(platform::CaptureEvent::Finished {
        reason: StopReason::UserStopped,
        kernel_dropped: Knowledge::Known(2),
        queue_dropped: 3,
    });
    let ctx = egui::Context::default();
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    loop {
        app.drain_preparations();
        app.poll_managed_seal(&ctx);
        if !app.capture_busy() {
            break;
        }
        assert!(Instant::now() < deadline, "timed out: {}", app.status);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(app.status.contains("录制已保存"), "{}", app.status);
    let opened = source::IndexedRecording::open(&directory).unwrap();
    assert_eq!(opened.read_frame(0).unwrap().bytes, raw);
    assert_eq!(
        opened.managed_metadata().unwrap()["quality"]["application_dropped"].as_u64(),
        Some(3)
    );
    assert_eq!(
        opened.managed_metadata().unwrap()["quality"]["kernel_dropped"].as_u64(),
        Some(2)
    );
    drop(opened);
    app.managed_config = Some(config.clone());
    let wait_open = |app: &mut Analyzer| {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while app.open_rx.is_some() && Instant::now() < deadline {
            app.poll_open(&ctx);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(app.open_rx.is_none(), "open worker did not finish");
    };
    app.request_managed_open(id.clone(), directory.clone(), &ctx);
    wait_open(&mut app);
    assert!(app.opened_index.is_some(), "{}", app.status);
    assert!(app.status.contains("已打开索引会话"));
    // Drop the original live session lease. The archive is now the only UI
    // owner; gate its actual background import before source::open begins.
    app.session = source::sample();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
    app.open_test_gate = Some((ready_tx, resume_rx));
    app.request_action(Action::OpenArchiveCapture, &ctx);
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    app.opened_index = None;
    let exclusive =
        || crate::source::managed_lease::ManagedRecordLease::exclusive(&parent, &id, |_, _| Ok(()));
    assert!(
        exclusive().is_err(),
        "background handoff must retain the archive lease"
    );
    resume_tx.send(()).unwrap();
    wait_open(&mut app);
    assert!(app.status.contains("已打开抓包文件"), "{}", app.status);
    assert!(
        exclusive().is_ok(),
        "exclusive access returns after independent import finishes"
    );
    app.opened_index = None;
    app.request_managed_open("capture-wrong".into(), directory.clone(), &ctx);
    wait_open(&mut app);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("列表已变化"));
    assert!(
        app.open_issue.is_none(),
        "retry must not bypass scope verification"
    );
    app.request_managed_open(id.clone(), directory.clone(), &ctx);
    app.managed_config = None;
    wait_open(&mut app);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("保存位置已改变"));
    app.managed_config = Some(config);
    app.unsaved = true;
    app.request_managed_open(id.clone(), directory.clone(), &ctx);
    assert!(matches!(app.pending, Some(Action::OpenManaged)));
    assert!(app.open_rx.is_none());
    app.pending = None;
    app.pending_managed_open = None;
    app.unsaved = false;
    std::fs::remove_file(directory.join(".sealed-v1")).unwrap();
    app.request_managed_open(id, directory.clone(), &ctx);
    wait_open(&mut app);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("尚未封存"));
    drop(app);
    std::fs::remove_dir_all(parent).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn managed_capture_failed_limit_is_left_unsealed() {
    use crate::recording_staging::{ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy};
    use protocol_analyzer_core::{Knowledge, SourceMetadata, StopReason};
    let parent = std::env::temp_dir().join(format!("pa-managed-limit-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let reserved = RecordingStorageConfig {
        selected_parent: parent.clone(),
        retention: RetentionPolicy::default(),
        automatic_retention: false,
    }
    .reserve(ManagedCaptureKind::Pktap)
    .unwrap();
    let directory = reserved.directory.clone();
    let mut app = test_app();
    app.session = Session::new_live_managed(
        SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        },
        &reserved,
    )
    .unwrap();
    app.managed_reserved = Some(reserved);
    app.capture_session_started = true;
    app.finish_capture(
        StopReason::Failed("capture reached 4 GiB recording limit".into()),
        Knowledge::Unknown,
        0,
        Some(None),
    );
    assert!(!app.managed_finishing);
    assert!(!directory.join(".sealed-v1").exists());
    assert!(directory.join(".active-v1").exists());
    assert!(app.status.contains("未完成录制保留"));
    drop(app);
    std::fs::remove_dir_all(parent).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn automatic_retention_is_scheduled_once_only_after_a_successful_seal() {
    use crate::recording_library::auto::{AutoPolicy, AutomaticRetention};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let snapshot = || ManagedAutoPolicySnapshot {
        parent: std::path::PathBuf::from("/tmp/managed-recordings"),
        policy: AutoPolicy {
            automatic: AutomaticRetention::AfterSuccessfulSeal,
            retain_seconds: Some(86_400),
            max_recognized_bytes: None,
            max_records: 16,
        },
    };
    let receipt = || source::ManagedSealReceipt {
        path: std::path::PathBuf::from("/tmp/managed-recordings/record"),
        authoritative_capture: true,
        reconstructed_input_bytes: 0,
        capture_bytes: 1,
    };
    let scheduled = AtomicUsize::new(0);
    let (saved, work) = after_successful_managed_seal(Some(snapshot()), Ok(receipt()), |_, _| {
        scheduled.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    assert_eq!(saved.capture_bytes, 1);
    assert_eq!(work, Some(()));
    assert_eq!(scheduled.load(Ordering::SeqCst), 1);

    let scheduled = AtomicUsize::new(0);
    let failed: Result<source::ManagedSealReceipt, String> = Err("seal failed".into());
    assert!(
        after_successful_managed_seal(Some(snapshot()), failed, |_, _| {
            scheduled.fetch_add(1, Ordering::SeqCst);
        })
        .is_err()
    );
    assert_eq!(scheduled.load(Ordering::SeqCst), 0);
}

#[test]
fn shared_analyzer_viewport_provider_reads_verified_snapshot_without_mirroring() {
    use crate::remote::{range_view::Filter, shared_view::TimeBounds};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let calls = Arc::clone(&seen);
    let row = json!({"packet_id":"2","time_ns":"150","linktype":1,"captured_len":2,
        "original_len":2,"protocol":"UDP","summary":"test","source_mac":null,
        "destination_mac":null,"source_ip":null,"destination_ip":null});
    let server_row = row.clone();
    let rpc = Arc::new(move |request: Value| {
        calls.lock().unwrap().push(request.clone());
        let snapshot = request["through_id"].clone();
        match request["op"].as_str().unwrap() {
            "range_buckets" => Ok(json!({"buckets":[{"start_ns":request["start_ns"],"count":1,
                "protocol_counts":{"UDP":1}}],"next_after_id":null,"snapshot_last_id":snapshot})),
            "range_rows" => Ok(
                json!({"rows":[server_row.clone()],"next_before_id":null,"snapshot_last_id":snapshot}),
            ),
            "packet" => Ok(
                json!({"row":server_row.clone(),"raw_hex":"beef","fields":[],"truncated_fields":false}),
            ),
            op => Err(format!("unexpected operation {op}")),
        }
    });
    let status = json!({"session_id":"provider-test","interface":"fixture","packets":"2",
        "first_ns":"100","last_ns":"200","state":"stopped","range_bucket_protocols":1});
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    app.local.remote = crate::remote::Remote::test_range_source(status, Some(rpc)).unwrap();
    let (identity, count, _) = app.local.remote.selected_source().unwrap();
    let bounds = TimeBounds::new(100, 200).unwrap();
    let scope = bounds
        .scope(count, 0.0, 0.000000101, Filter::default())
        .unwrap();
    let _ = app.remote_mut();
    app.remote_pane
        .as_mut()
        .unwrap()
        .prepare_viewport_provider(&app.local.remote)
        .unwrap();
    let provider = app.remote_mut().viewport_provider.as_mut().unwrap();
    assert_eq!(provider.source, identity);
    provider
        .histogram(viewport_provider::Chart::Overview, scope.clone(), 101)
        .unwrap();
    provider
        .histogram(viewport_provider::Chart::Viewport, scope.clone(), 101)
        .unwrap();
    provider.page(scope, None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !provider.idle() {
        provider.poll(&ctx);
        assert!(
            Instant::now() < deadline,
            "provider timed out: {:?}",
            provider.error
        );
        assert!(
            provider.error.is_none(),
            "provider failed: {:?}",
            provider.error
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(provider.overview.as_ref().unwrap().protocols[0].1, vec![1]);
    assert_eq!(provider.viewport.as_ref().unwrap().protocols[0].1, vec![1]);
    assert_eq!(provider.rows[0].packet_id, 2);
    let selected = provider.rows[0].clone();
    provider.select(&selected).unwrap();
    while !provider.idle() {
        provider.poll(&ctx);
        assert!(
            Instant::now() < deadline,
            "detail timed out: {:?}",
            provider.error
        );
        assert!(
            provider.error.is_none(),
            "detail failed: {:?}",
            provider.error
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(provider.detail.as_ref().unwrap().raw, [0xbe, 0xef]);
    assert!(app.remote_mut().session.packets.is_empty());
    let calls = seen.lock().unwrap();
    assert_eq!(
        calls.iter().filter(|v| v["op"] == "range_buckets").count(),
        2
    );
    assert!(calls.iter().any(|v| v["op"] == "packet"));
    assert!(!calls.iter().any(|v| v["op"] == "frames"));
}

#[test]
fn shared_workspace_renders_remote_viewport_and_opens_verified_detail() {
    use egui::{Event, Modifiers, PointerButton};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let recorded = calls.clone();
    let row = json!({"packet_id":"2","time_ns":"1500000000","linktype":1,"captured_len":2,
        "original_len":2,"protocol":"UDP","summary":"fixture","source_mac":null,
        "destination_mac":null,"source_ip":null,"destination_ip":null});
    let rpc = Arc::new(move |request: Value| {
        recorded.lock().unwrap().push(request.clone());
        let snapshot = request["through_id"].clone();
        match request["op"].as_str().unwrap() {
            "range_buckets" => {
                Ok(json!({"buckets":[],"next_after_id":null,"snapshot_last_id":snapshot}))
            }
            "range_rows" => {
                Ok(json!({"rows":[row.clone()],"next_before_id":null,"snapshot_last_id":snapshot}))
            }
            "packet" => {
                Ok(json!({"row":row.clone(),"raw_hex":"beef","fields":[],"truncated_fields":false}))
            }
            op => Err(format!("unexpected {op}")),
        }
    });
    let status = json!({"session_id":"shared-view-test","interface":"fixture","packets":"2",
        "first_ns":"1000000000","last_ns":"2000000000","state":"stopped","range_bucket_protocols":1});
    let ctx = egui::Context::default();
    // The application deliberately closes its inspector when egui only offers
    // embedded viewports. Supply a child renderer as the native window does,
    // so the asynchronous remote detail can arrive while the inspector is open.
    ctx.set_embed_viewports(false);
    let child = egui::Context::default();
    theme::install_numeric_font(&child);
    egui::Context::set_immediate_viewport_renderer(move |_, mut viewport| {
        let mut input = egui::RawInput {
            viewport_id: viewport.ids.this,
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 640.0))),
            ..Default::default()
        };
        input.viewports.entry(viewport.ids.this).or_default();
        let _ = child.run(input, |ctx| (viewport.viewport_ui_cb)(ctx));
    });
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.shared_viewport_qa = true;
    app.local.remote = crate::remote::Remote::test_range_source(status, Some(rpc.clone())).unwrap();
    let mut frame = eframe::Frame::_new_kittest();
    fn draw(
        ctx: &egui::Context,
        app: &mut SharedAnalyzer,
        frame: &mut eframe::Frame,
        events: Vec<Event>,
    ) -> egui::FullOutput {
        ctx.run(
            egui::RawInput {
                time: Some(ctx.input(|i| i.time) + 0.1),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, frame),
        )
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
        let ready = app
            .remote_mut()
            .viewport_provider
            .as_ref()
            .is_some_and(|p| p.overview.is_some() && p.viewport.is_some() && !p.rows.is_empty());
        if ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "remote workspace timed out: {:?}",
            app.remote_mut()
                .viewport_provider
                .as_ref()
                .and_then(|p| p.error.as_ref())
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let find = Event::Key {
        key: egui::Key::F,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::COMMAND,
    };
    for filter_open in [true, false] {
        let _ = draw(&ctx, &mut app, &mut frame, vec![find.clone()]);
        let remote = app.remote_mut();
        assert_eq!(remote.filter_panel_open, filter_open);
        assert_eq!(remote.main_view, MainView::Topology);
        assert!(!remote.packet_quick_search_focus);
    }
    let output = draw(&ctx, &mut app, &mut frame, vec![]);
    let button = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "报文" => {
                let rect = text
                    .galley
                    .rect
                    .translate(text.pos.to_vec2())
                    .intersect(shape.clip_rect);
                rect.is_positive().then_some(rect.center())
            }
            _ => None,
        })
        .expect("remote view has a visible packets tab");
    let press = |pressed| Event::PointerButton {
        pos: button,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let _ = draw(
        &ctx,
        &mut app,
        &mut frame,
        vec![Event::PointerMoved(button)],
    );
    let _ = draw(&ctx, &mut app, &mut frame, vec![press(true)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![press(false)]);
    for _ in 0..4 {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
    }
    let output = draw(&ctx, &mut app, &mut frame, vec![]);
    let point = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "#2" => {
                let rect = text
                    .galley
                    .rect
                    .translate(text.pos.to_vec2())
                    .intersect(shape.clip_rect);
                rect.is_positive().then_some(rect.center())
            }
            _ => None,
        })
        .expect("shared packet row is visible");
    let pointer = |pressed| Event::PointerButton {
        pos: point,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let _ = draw(&ctx, &mut app, &mut frame, vec![Event::PointerMoved(point)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![pointer(true)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![pointer(false)]);
    loop {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
        if app
            .remote_mut()
            .detail_snapshot
            .as_ref()
            .is_some_and(|d| d.index == 1 && d.raw.as_ref().is_ok_and(|raw| raw == &[0xbe, 0xef]))
        {
            break;
        }
        let remote_pane = app.remote_mut();
        assert!(Instant::now() < deadline, "inspector did not open selected remote row: selected={:?}, open={}, provider_error={:?}, detail_received={}, requests={:?}", remote_pane.selected, remote_pane.drawer_open, remote_pane.viewport_provider.as_ref().and_then(|p| p.error.as_ref()), remote_pane.viewport_provider.as_ref().is_some_and(|p| p.detail.is_some()), calls.lock().unwrap().iter().map(|v| v["op"].clone()).collect::<Vec<_>>());
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(app.remote_mut().session.packets.is_empty());
    app.remote_mut().selection = Some((0.4, 0.6));
    loop {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
        if calls.lock().unwrap().iter().any(|v| {
            v["op"] == "range_rows" && v["start_ns"] == "1400000000" && v["end_ns"] == "1600000000"
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "selection did not request the real interval"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!calls.lock().unwrap().iter().any(|v| v["op"] == "frames"));
    app.local.remote.open = false;
    let _ = draw(&ctx, &mut app, &mut frame, vec![]);
    assert!(ctx
        .data(
            |d| d.get_temp::<Option<timeline_ui::RemoteTimelineFrame>>(egui::Id::new(
                "shared-remote-timeline"
            ))
        )
        .flatten()
        .is_none());
    let replacement = json!({"session_id":"replacement","interface":"fixture","packets":"2",
        "first_ns":"1000000000","last_ns":"2000000000","state":"stopped","range_bucket_protocols":1});
    app.local.remote = crate::remote::Remote::test_range_source(replacement, Some(rpc)).unwrap();
    let _ = draw(&ctx, &mut app, &mut frame, vec![]);
    assert_eq!(
        app.remote_mut()
            .viewport_provider
            .as_ref()
            .unwrap()
            .source
            .session,
        "replacement"
    );
    assert!(app.remote_mut().detail_snapshot.is_none());
    assert!(app.remote_mut().selection.is_none());
}

#[test]
fn initial_stopped_remote_fits_like_file_only_when_view_is_untouched() {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx);
    let mut app = SharedAnalyzer::new(&cc);
    app.remote_mut()
        .load(source::sample(), "remote fixture".into());
    let expected = (0.0, app.remote_mut().session.duration().max(0.001));
    app.remote_mut().follow_latest();
    app.initial_stopped_fit = app
        .remote_mut()
        .live_frame
        .map(|frame| (frame.detail_span, frame.overview_span));
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote_mut().view, expected);
    assert!(!app.remote_mut().follow_live);
    assert!(app.remote_mut().live_frame.is_none());

    app.remote_mut().follow_latest();
    app.initial_stopped_fit = app
        .remote_mut()
        .live_frame
        .map(|frame| (frame.detail_span, frame.overview_span));
    app.remote_mut().selection = Some((0.1, 0.2));
    let view = app.remote_mut().view;
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote_mut().view, view);
    assert_eq!(app.remote_mut().selection, Some((0.1, 0.2)));
    app.remote_mut().selection = None;
    app.remote_mut().follow_live = false;
    app.remote_mut().view = (0.3, 0.8);
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote_mut().view, (0.3, 0.8));

    app.remote_mut().follow_latest();
    app.initial_stopped_fit = None; // A session selected while running never requests offline fit.
    let live_view = app.remote_mut().view;
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote_mut().view, live_view);
    assert!(app.remote_mut().follow_live);
}

#[test]
fn embedded_inspector_auto_falls_back_when_viewport_is_embedded_and_renders_inline() {
    use egui::{Event, Modifiers, PointerButton};
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.activate_frame(0);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, size: Vec2, events: Vec<Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                focused: true,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let wide = run(&mut app, Vec2::new(1280.0, 800.0), Vec::new());
    assert!(
        app.drawer_open,
        "embedded viewport must keep inspector open via inline fallback"
    );
    assert!(app.viewport_embedded_unsupported);
    assert!(app.use_embedded_inspector());
    assert!(
        wide.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text().starts_with("#1 · "))),
        "embedded inspector header must render inside wide main window"
    );
    // Clicking inside the embedded inspector keeps it open.
    let header_pos = wide
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("#1 · ") => {
                Some(text.pos + text.galley.size() * 0.5)
            }
            _ => None,
        })
        .unwrap();
    let _ = run(
        &mut app,
        Vec2::new(1280.0, 800.0),
        vec![
            Event::PointerMoved(header_pos),
            Event::PointerButton {
                pos: header_pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
            Event::PointerButton {
                pos: header_pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            },
        ],
    );
    assert!(
        app.drawer_open,
        "clicking inside embedded inspector must not dismiss it"
    );
    // On a narrow window, embedded inspector docks cleanly at the bottom.
    let narrow = run(&mut app, Vec2::new(780.0, 560.0), Vec::new());
    let bottom_header = narrow
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("#1 · ") => Some(text.pos),
            _ => None,
        })
        .expect("narrow window renders bottom embedded inspector");
    assert!(
        bottom_header.y > 200.0,
        "narrow window should place embedded inspector in bottom panel: y={}",
        bottom_header.y
    );
}

#[test]
fn refresh_detail_snapshot_caches_viewport_provider_detail_without_redecoding() {
    use serde_json::json;
    let row = json!({"packet_id":"2","time_ns":"1500000000","linktype":1,"captured_len":2,
        "original_len":2,"protocol":"UDP","summary":"fixture","source_mac":null,
        "destination_mac":null,"source_ip":null,"destination_ip":null});
    let rpc = std::sync::Arc::new(move |request: serde_json::Value| {
        let snapshot = request["through_id"].clone();
        match request["op"].as_str().unwrap() {
            "range_buckets" => {
                Ok(json!({"buckets":[],"next_after_id":null,"snapshot_last_id":snapshot}))
            }
            "range_rows" => {
                Ok(json!({"rows":[row.clone()],"next_before_id":null,"snapshot_last_id":snapshot}))
            }
            "packet" => {
                Ok(json!({"row":row.clone(),"raw_hex":"beef","fields":[],"truncated_fields":false}))
            }
            op => Err(format!("unexpected {op}")),
        }
    });
    let status = json!({"session_id":"cache-guard","interface":"fixture","packets":"2",
        "first_ns":"1000000000","last_ns":"2000000000","state":"stopped","range_bucket_protocols":1});
    let remote = crate::remote::Remote::test_range_source(status, Some(rpc)).unwrap();
    let mut app = test_app();
    app.prepare_viewport_provider(&remote).unwrap();
    app.selected = Some(1);
    app.drawer_open = true;
    app.detail_snapshot = Some(DetailSnapshot {
        generation: app.session_generation,
        index: 1,
        protocol: "CACHED_SENTINEL".into(),
        original_len: 2,
        section: 0,
        relative_time: 0.5,
        timestamp_ns: Ok(Some(1_500_000_000)),
        linktype: Some(1),
        source: "a".into(),
        destination: "b".into(),
        fields: Ok(Vec::new()),
        layers: Vec::new(),
        l7: None,
        attribution: None,
        direction: None,
        raw: Ok(vec![0xbe, 0xef]),
    });
    app.viewport_provider.as_mut().unwrap().detail = Some(crate::remote::range_view::Detail {
        row: crate::remote::range_view::Row {
            local_section: None,
            packet_id: 2,
            time_ns: 1_500_000_000,
            linktype: 1,
            captured_len: 2,
            original_len: 2,
            protocol: "UDP".into(),
            summary: "fixture".into(),
            source_mac: None,
            destination_mac: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
        },
        raw: vec![0xbe, 0xef],
        fields: Vec::new(),
        truncated_fields: false,
        local_clock: None,
        local_attribution: None,
        local_direction: None,
    });
    app.refresh_detail_snapshot();
    assert_eq!(
        app.detail_snapshot.as_ref().unwrap().protocol,
        "CACHED_SENTINEL",
        "matching generation+index must short-circuit before viewport_provider re-decoding"
    );
}

#[test]
fn packet_row_quick_filter_actions_apply_source_destination_and_protocol_filters() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let session = source::open(&fixture).unwrap();
    app.load(session, "coursework".into());
    let (src, dst) = app.session.packet_endpoints(0);
    let proto = app.session.packets[0].protocol.clone();

    app.handle_packet_row_action(
        &ctx,
        packet_list::RowAction::FilterSource,
        0,
        &src,
        &dst,
        &proto,
    );
    assert!(!app.packet_filters.is_empty());
    assert!(app.filtered_contains(0));

    app.apply_packet_filters(PacketFilterSet::default());
    app.handle_packet_row_action(
        &ctx,
        packet_list::RowAction::FilterDestination,
        0,
        &src,
        &dst,
        &proto,
    );
    assert!(!app.packet_filters.is_empty());
    assert!(app.filtered_contains(0));

    app.apply_packet_filters(PacketFilterSet::default());
    app.handle_packet_row_action(
        &ctx,
        packet_list::RowAction::FilterProtocol,
        0,
        &src,
        &dst,
        &proto,
    );
    assert!(!app.packet_filters.is_empty());
    assert!(app.filtered_contains(0));
    assert!((0..app.filtered_len())
        .flat_map(|i| app.filtered_page(i, 1))
        .all(|id| app.session.packets[id].protocol == proto));
}

#[test]
fn two_zone_workspace_places_the_filter_at_the_side_or_above_packets() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(source::sample(), "sample".into());
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let first = render(&mut app, vec![]);
    assert_eq!(app.main_view, MainView::Topology);
    assert!(!app.filter_panel_open && !app.timeline_tracks_expanded);
    assert!(visible_text(&first, |t| t == "高级筛选…").is_none());
    assert!(visible_text(&first, |t| t == "+ 轨道" || t == "轨道管理").is_none());

    let button = visible_text(&first, |t| t == "筛选").unwrap().center();
    for pressed in [true, false] {
        render(
            &mut app,
            timeline_pointer(button, egui::PointerButton::Primary, pressed),
        );
    }
    let topology = render(&mut app, vec![]);
    assert!(app.filter_panel_open);
    let side = visible_text(&topology, |t| t == "高级筛选…").unwrap();
    assert!(side.left() > 1280.0 * 0.64);
    let plot = |out: &egui::FullOutput| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == TIMELINE_BG && rect.rect.width() > 1000.0 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(plot(&topology), plot(&first));

    app.execute_palette_command(
        &ctx,
        command_palette::Command::SwitchAnalysis(inspector_ui::AnalysisMode::Packets),
    );
    let packets = render(&mut app, vec![]);
    let top = visible_text(&packets, |t| t == "高级筛选…").unwrap();
    let search = visible_text(&packets, |t| t.starts_with("查找协议")).unwrap();
    assert!(top.top() < search.top());
    assert!(top.right() > side.right() - 8.0);
    assert!(search.left() < 50.0);
    assert_eq!(plot(&packets), plot(&first));
}

#[test]
fn command_palette_updates_workspace_view_and_toggles() {
    use command_palette::Command::*;
    use inspector_ui::AnalysisMode;

    let ctx = egui::Context::default();
    let mut app = Analyzer::new_dormant();
    assert_eq!(app.main_view, MainView::Topology);
    assert_eq!(app.diagnostics_mode, AnalysisMode::Connections);
    for mode in [
        AnalysisMode::Packets,
        AnalysisMode::Transactions,
        AnalysisMode::Topology,
    ] {
        app.execute_palette_command(&ctx, SwitchAnalysis(mode));
        let expected = match mode {
            AnalysisMode::Packets => MainView::Packets,
            AnalysisMode::Transactions => MainView::Diagnostics,
            _ => MainView::Topology,
        };
        assert_eq!(app.main_view, expected);
        assert_eq!(
            workbench_integration::packets(&ctx, app.session_generation),
            expected == MainView::Packets
        );
    }
    assert_eq!(app.diagnostics_mode, AnalysisMode::Transactions);
    for expanded in [true, false] {
        app.execute_palette_command(&ctx, ToggleFilterPanel);
        app.execute_palette_command(&ctx, ToggleTimelineTracks);
        assert_eq!(app.filter_panel_open, expanded);
        assert_eq!(app.timeline_tracks_expanded, expanded);
    }
}

#[test]
fn workspace_keyboard_navigation_moves_selection_opens_closes_inspector_toggles_replay_and_saves() {
    use egui::{Event, Key, Modifiers};
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.selected = None;
    app.drawer_open = false;
    app.save_dialog_intercept = Some(0);
    test_packet_page(&ctx, &mut app);
    let mut frame = eframe::Frame::_new_kittest();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let key = |k, modifiers| {
        vec![Event::Key {
            key: k,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }]
    };
    let mut run = |app: &mut Analyzer, events: Vec<Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                focused: true,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let _ = run(&mut app, Vec::new());
    let top_id = app.displayed_packet_page(0, 1, true)[0];
    let second_id = app.displayed_packet_page(1, 1, true)[0];

    let _ = run(&mut app, key(Key::ArrowDown, Modifiers::NONE));
    assert_eq!(app.selected, Some(top_id));
    let _ = run(&mut app, key(Key::ArrowDown, Modifiers::NONE));
    assert_eq!(app.selected, Some(second_id));
    let _ = run(&mut app, key(Key::ArrowUp, Modifiers::NONE));
    assert_eq!(app.selected, Some(top_id));

    let _ = run(&mut app, key(Key::Enter, Modifiers::NONE));
    assert!(app.drawer_open, "Enter opens inspector for selected packet");

    // Modal blocks Escape from closing Inspector.
    app.pending = Some(Action::Start);
    let _ = run(&mut app, Vec::new());
    let _ = run(&mut app, key(Key::Escape, Modifiers::NONE));
    assert!(
        app.drawer_open,
        "modal must block Escape from closing inspector"
    );
    app.pending = None;
    let _ = run(&mut app, Vec::new());

    let _ = run(&mut app, key(Key::Escape, Modifiers::NONE));
    assert!(!app.drawer_open, "Escape in root viewport closes inspector");

    // Space toggles replay play/pause.
    assert!(!app.playing);
    let _ = run(&mut app, key(Key::Space, Modifiers::NONE));
    assert!(app.playing && app.replay_active);
    let _ = run(&mut app, key(Key::Space, Modifiers::NONE));
    assert!(!app.playing);

    // Cmd+S triggers save dialog.
    let _ = run(&mut app, key(Key::S, Modifiers::COMMAND));
    assert_eq!(app.save_dialog_intercept, Some(1));
}

#[test]
fn embedded_stream_find_takes_escape_before_sidebar_and_inspector_without_focus() {
    use egui::{Event, Key, Modifiers, ViewportId};

    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    app.inspector_embedded = true;
    app.activate_frame(0);
    app.pending_open_stream_disclosure = true;
    app.filter_panel_open = true;
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1440.0, 900.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let escape = || Event::Key {
        key: Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    render(&mut app, vec![]);
    let toolbar = render(&mut app, vec![]);
    let find = visible_text(&toolbar, |text| text == "查找")
        .unwrap()
        .center();
    for pressed in [true, false] {
        render(
            &mut app,
            timeline_pointer(find, egui::PointerButton::Primary, pressed),
        );
    }
    assert!(Analyzer::stream_find_is_open(&ctx, ViewportId::ROOT));
    render(
        &mut app,
        vec![Event::Ime(egui::ImeEvent::Preedit("sou".into()))],
    );
    render(&mut app, vec![escape()]);
    assert!(Analyzer::stream_find_is_open(&ctx, ViewportId::ROOT));
    app.command_palette.open_fresh();
    render(&mut app, vec![]);
    render(&mut app, vec![escape()]);
    assert!(!app.command_palette.open);
    assert!(Analyzer::stream_find_is_open(&ctx, ViewportId::ROOT));
    ctx.memory_mut(|m| m.stop_text_input());
    render(&mut app, vec![]);
    assert!(!ctx.wants_keyboard_input());
    render(&mut app, vec![escape()]);
    assert!(!Analyzer::stream_find_is_open(&ctx, ViewportId::ROOT));
    assert!(app.filter_panel_open && app.drawer_open);
    render(&mut app, vec![escape()]);
    assert!(!app.filter_panel_open && app.drawer_open);
    render(&mut app, vec![escape()]);
    assert!(!app.drawer_open);
}

#[test]
fn workspace_escape_peels_one_layer_and_preserves_track_and_view() {
    use egui::{Event, Key, Modifiers};

    let ctx = timeline_test_context();
    let mut app = focus_context_test_app();
    app.initial_placement_pending = false;
    app.inspector_embedded = true;
    app.track_scope = TrackScope::App(None);
    app.packet_quick_search = "udp".into();
    app.apply_packet_filters(parse_quick_search_filter("10.0.0.2"));
    app.replay_active = true;
    app.playhead = 1.5;
    app.activate_frame(1);
    app.filter_panel_open = true;
    app.show_settings = true;
    app.command_palette.open_fresh();
    let view = app.view;
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    run(&mut app, vec![]);

    for closed in 0..7 {
        run(
            &mut app,
            vec![Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(!app.command_palette.open);
        assert_eq!(app.show_settings, closed < 1);
        assert_eq!(app.filter_panel_open, closed < 2);
        assert_eq!(app.drawer_open, closed < 3);
        assert_eq!(app.replay_active, closed < 4);
        assert_eq!(app.selection.is_some(), closed < 5);
        assert_eq!(!app.packet_filters.is_empty(), closed < 6);
        assert_eq!(!app.packet_quick_search.is_empty(), closed < 6);
        assert!(app.track_scope == TrackScope::App(None));
        assert_eq!(app.view, view);
    }
}

#[test]
fn workspace_view_shortcuts_and_packet_navigation_respect_remote_mode_and_focus() {
    use egui::{Event, Key, Modifiers};

    for remote in [false, true] {
        let ctx = timeline_test_context();
        let mut app = test_app();
        app.load(source::sample(), "sample".into());
        app.initial_placement_pending = false;
        app.workspace_remote = remote;
        app.remote.open = remote;
        app.inspector_embedded = true;
        if remote {
            app.remote_complete = true;
            app.save_dialog_intercept = Some(0);
            assert!(!app.can_save_remote_capture());
            assert!(!app.save_dialog(&ctx, None));
            assert_eq!(app.save_dialog_intercept, Some(0));
        }
        let mut frame = eframe::Frame::_new_kittest();
        let mut press = |app: &mut Analyzer, key, modifiers| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 800.0))),
                    events: vec![Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers,
                    }],
                    ..Default::default()
                },
                |ctx| eframe::App::update(app, ctx, &mut frame),
            )
        };

        for (key, view) in [
            (Key::Num2, MainView::Packets),
            (Key::Num1, MainView::Topology),
            (Key::Num3, MainView::Diagnostics),
        ] {
            press(&mut app, key, Modifiers::NONE);
            assert_eq!(app.main_view, view);
            if view != MainView::Packets {
                for key in [Key::ArrowDown, Key::ArrowUp, Key::Enter] {
                    press(&mut app, key, Modifiers::NONE);
                    assert!(app.selected.is_none() && !app.drawer_open);
                }
            }
        }
        press(&mut app, Key::Num1, Modifiers::ALT);
        assert_eq!(app.main_view, MainView::Diagnostics);
        press(&mut app, Key::K, Modifiers::COMMAND);
        assert!(app.command_palette.open);
        press(&mut app, Key::Num1, Modifiers::NONE);
        assert_eq!(app.main_view, MainView::Diagnostics);
        press(&mut app, Key::K, Modifiers::COMMAND);
        assert!(!app.command_palette.open);

        #[cfg(target_os = "macos")]
        {
            press(&mut app, Key::K, Modifiers::CTRL);
            assert!(
                !app.command_palette.open,
                "Ctrl+K must not hijack macOS text editing"
            );
            press(&mut app, Key::F, Modifiers::CTRL);
            assert_eq!(
                app.main_view,
                MainView::Diagnostics,
                "Ctrl+F must not hijack macOS text editing"
            );
        }

        press(&mut app, Key::F, Modifiers::COMMAND);
        assert_eq!(app.main_view, MainView::Packets);
        assert!(ctx.wants_keyboard_input());
        press(&mut app, Key::Num1, Modifiers::NONE);
        assert_eq!(app.main_view, MainView::Packets);
        app.filter_panel_open = true;
        press(&mut app, Key::Escape, Modifiers::NONE);
        assert!(app.filter_panel_open, "search field gets the first Escape");
        press(&mut app, Key::Escape, Modifiers::NONE);
        assert!(!app.filter_panel_open);
    }
}

#[test]
fn dropped_pcap_file_opens_when_idle_and_is_blocked_while_capturing() {
    use std::time::{Duration, Instant};
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    let mut frame = eframe::Frame::_new_kittest();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 700.0));
    let mut run_drop = |app: &mut Analyzer, path: Option<PathBuf>| {
        let dropped_files = path
            .into_iter()
            .map(|p| egui::DroppedFile {
                path: Some(p),
                ..Default::default()
            })
            .collect();
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                dropped_files,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };

    // Blocked while capturing (simulated via prepare_outstanding > 0).
    app.prepare_outstanding = 1;
    let _ = run_drop(&mut app, Some(fixture.clone()));
    assert!(app.open_rx.is_none());
    assert!(app.status.contains("请先停止采集"));
    app.prepare_outstanding = 0;

    // Unsupported extension rejected cleanly.
    let _ = run_drop(&mut app, Some(PathBuf::from("/tmp/notes.txt")));
    assert!(app.open_rx.is_none());
    assert!(app.status.contains("仅支持拖放打开"));

    // Unsaved capture prompts before replacing.
    app.unsaved = true;
    let _ = run_drop(&mut app, Some(fixture.clone()));
    assert!(matches!(app.pending, Some(Action::OpenDropped)));
    assert_eq!(app.pending_dropped_open.as_deref(), Some(fixture.as_path()));
    app.pending = None;
    app.pending_dropped_open = None;
    app.unsaved = false;

    // Idle drop opens the capture file.
    let _ = run_drop(&mut app, Some(fixture.clone()));
    assert!(app.open_rx.is_some());
    let deadline = Instant::now() + Duration::from_secs(4);
    while app.open_rx.is_some() {
        let _ = run_drop(&mut app, None);
        assert!(
            Instant::now() < deadline,
            "dropped capture did not finish opening"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(app.session.packets.len(), 7);
}

#[cfg(test)]
mod local_paged_workbench_tests {
    mod investigation_journeys { include!("investigation_journeys.rs"); }
    use super::*;
    use std::time::{Duration, Instant};

    fn rendered_texts(output: &egui::FullOutput) -> Vec<String> {
        let mut texts = Vec::new();
        for clipped in &output.shapes {
            if let egui::Shape::Text(text) = &clipped.shape {
                texts.push(text.galley.text().to_owned());
            }
        }
        texts
    }

    fn run_shared(
        shared: &mut SharedAnalyzer,
        ctx: &egui::Context,
        frame: &mut eframe::Frame,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(shared, ctx, frame),
        )
    }

    fn open_local_paged(
        fixture: &Path,
        cache_root: Option<PathBuf>,
    ) -> (SharedAnalyzer, egui::Context, eframe::Frame) {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut shared = SharedAnalyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        shared.local.initial_placement_pending = false;
        shared.local.local_paged_override = Some(true);
        shared.local.local_cache_root_override = Some(cache_root);
        let mut frame = eframe::Frame::_new_kittest();
        shared
            .local
            .start_open(fixture.to_path_buf(), OpenKind::Capture, &ctx);
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.local.open_rx.is_some() {
            let _ = run_shared(&mut shared, &ctx, &mut frame, Vec::new());
            assert!(
                Instant::now() < deadline,
                "local paged open did not finish in time"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            shared
                .local
                .viewport_provider
                .as_ref()
                .is_some_and(|p| p.is_local()),
            "expected local paged provider, status={}",
            shared.local.status
        );
        (shared, ctx, frame)
    }

    fn pump_local_until_idle(
        shared: &mut SharedAnalyzer,
        ctx: &egui::Context,
        frame: &mut eframe::Frame,
    ) -> egui::FullOutput {
        let deadline = Instant::now() + Duration::from_secs(10);
        let _ = run_shared(shared, ctx, frame, Vec::new());
        loop {
            let ready = shared.local.viewport_provider.as_ref().is_some_and(|p| {
                p.idle()
                    && (p.error.is_some()
                        || p.filter_error.is_some()
                        || (p.overview.is_some()
                            && p.viewport.is_some()
                            && p.local_packet_count().is_some()
                            && p.protocol_facets_snapshot().0.is_some()
                            && !p.protocol_facets_snapshot().1))
            });
            if ready {
                // One extra render pass so UI reflects the just-arrived SQLite snapshot.
                return run_shared(shared, ctx, frame, Vec::new());
            }
            assert!(
                Instant::now() < deadline,
                "local paged provider did not settle: error={:?} filter_error={:?} rows={} count={:?}",
                shared
                    .local
                    .viewport_provider
                    .as_ref()
                    .and_then(|p| p.error.as_ref()),
                shared
                    .local
                    .viewport_provider
                    .as_ref()
                    .and_then(|p| p.filter_error.as_ref()),
                shared
                    .local
                    .viewport_provider
                    .as_ref()
                    .map_or(0, |p| p.rows.len()),
                shared
                    .local
                    .viewport_provider
                    .as_ref()
                    .and_then(|p| p.local_packet_count()),
            );
            std::thread::sleep(Duration::from_millis(5));
            let _ = run_shared(shared, ctx, frame, Vec::new());
        }
    }

    #[test]
    fn background_paged_save_keeps_original_bytes_and_paged_query_issue_keeps_rows() {
        let dir = TempDir::new("pa-paged-save-and-query");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        shared.local.switch_to_packets(&ctx);
        pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let path = dir.0.join("whole.pcapng");
        shared.local.unsaved = true;
        assert!(shared.local.start_capture_save(path.clone(), None, &ctx));
        wait_for_capture_save(&mut shared.local, &ctx);
        assert!(!shared.local.unsaved);
        assert_eq!(
            std::fs::read(path).unwrap(),
            std::fs::read(fixture).unwrap()
        );

        let rows = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .rows
            .clone();
        assert!(!rows.is_empty());
        shared.local.apply_packet_filters(
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: crate::source::packet_filter::DecodedField::TlsSni.predicate("", "server.example"),
                }],
            )
            .unwrap(),
        );
        let output = run_shared(&mut shared, &ctx, &mut frame, vec![]);
        assert_eq!(shared.local.viewport_provider.as_ref().unwrap().rows, rows);
        assert!(visible_text(&output, |s| s == "无法查询当前分页范围").is_some());
        assert!(visible_text(&output, |s| s == "技术详情").is_some());

        shared
            .local
            .switch_analysis(&ctx, inspector_ui::AnalysisMode::Diagnostics);
        let output = run_shared(&mut shared, &ctx, &mut frame, vec![]);
        assert!(visible_text(&output, |s| s == "无法查询当前分页范围").is_some());
        shared
            .local
            .apply_packet_filters(PacketFilterSet::default());
        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        assert!(visible_text(&output, |s| s == "无法查询当前分页范围").is_none());
    }

    #[test]
    fn paged_range_summary_copies_cached_and_exports_frozen_uncached_scope() {
        use inspector_ui::{AnalysisMode, ReportAction};

        let dir = TempDir::new("pa-paged-report");
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        shared
            .local
            .switch_analysis(&ctx, AnalysisMode::Connections);
        // Both views stay accessible. Switch using the same control as a
        // desktop user, then exercise cached analytics and frozen reports.
        let details = run_shared(&mut shared, &ctx, &mut frame, vec![]);
        assert!(visible_text(&details, |text| text == "双向连接").is_some());
        let summary = visible_text(&details, |text| text == "统计").expect("summary toggle").center();
        for pressed in [true, false] {
            run_shared(&mut shared, &ctx, &mut frame, timeline_pointer(summary, egui::PointerButton::Primary, pressed));
        }
        assert!(shared.local.diagnostics_summary);
        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let app = &mut shared.local;
        assert!(app.analysis_report_blocker().is_none());
        let frozen = app.freeze_analysis_report().unwrap();
        assert!(matches!(
            &frozen,
            AnalysisReport::Paged {
                analytics: PagedReportAnalytics::Cached(_),
                ..
            }
        ));
        let expected = frozen.render().unwrap();
        for label in ["# 范围统计摘要", "主要端点", "主要进程", "捕获质量"] {
            assert!(expected.contains(label), "{label}");
        }
        let copy = visible_text(&output, |text| text == "复制分析摘要")
            .unwrap()
            .center();
        for pressed in [true, false] {
            run_shared(
                &mut shared,
                &ctx,
                &mut frame,
                timeline_pointer(copy, egui::PointerButton::Primary, pressed),
            );
        }
        let app = &mut shared.local;
        let output = complete_report_jobs(app, &ctx, false, 0);
        assert!(output.platform_output.commands.iter().any(|command| {
            matches!(command, egui::OutputCommand::CopyText(text) if text == &expected)
        }));

        let destination = dir.0.join("frozen-scope.md");
        app.report_export_intercept = Some(destination.clone());
        app.replay_active = true;
        for playing in [true, false] {
            app.playing = playing;
            assert!(app.analysis_report_blocker().unwrap().contains("退出回放"));
            app.handle_analysis_report_action(&ctx, ReportAction::ExportReportMarkdown);
            assert_eq!(app.report_export_intercept.as_ref(), Some(&destination));
            assert!(app.analysis_report_jobs.is_empty());
        }
        app.replay_active = false;
        app.drag_start = Some(0.0);
        assert!(app
            .analysis_report_blocker()
            .unwrap()
            .contains("时间轴拖动"));
        app.drag_start = None;
        test_protocol_filter(app, FilterPredicate::Protocol("无效协议".into()));
        assert!(app
            .analysis_report_blocker()
            .unwrap()
            .contains("当前筛选条件"));
        app.handle_analysis_report_action(&ctx, ReportAction::ExportReportMarkdown);
        assert_eq!(app.report_export_intercept.as_ref(), Some(&destination));

        // The old full-range analytics are still published. A new range and filter must miss.
        let provider = app.viewport_provider.as_ref().unwrap();
        let (old_start, old_end) = provider.bounds.absolute();
        app.selection = Some((0.0, 1.0));
        test_protocol_filter(app, FilterPredicate::Protocol("UDP".into()));
        let provider = app.viewport_provider.as_ref().unwrap();
        assert!(provider.local_analytics_snapshot().0.is_some());
        let (scope, _) = app.local_paged_report_scope(provider).unwrap();
        assert_eq!(scope.start_ns, old_start);
        assert_eq!(scope.end_ns, old_start + 1_000_000_000);
        assert!(scope.end_ns < old_end);
        assert!(provider.local_analytics_for_scope(&scope).is_none());
        assert!(matches!(
            app.freeze_analysis_report().unwrap(),
            AnalysisReport::Paged {
                analytics: PagedReportAnalytics::Query(_),
                ..
            }
        ));
        let (release, gate) = std::sync::mpsc::channel();
        app.report_worker_gate = Some(gate);
        app.execute_palette_command(&ctx, command_palette::Command::ExportMarkdown);
        assert_eq!(app.analysis_report_jobs.len(), 1);
        assert!(!destination.exists());

        // Change the UI while the worker is blocked. The original exact snapshot must win.
        app.selection = None;
        test_protocol_filter(app, FilterPredicate::Protocol("TCP".into()));
        release.send(()).unwrap();
        complete_report_jobs(app, &ctx, false, 0);
        let exported = std::fs::read_to_string(&destination).unwrap();
        assert!(exported.contains(&format!("[{}, {}) ns", scope.start_ns, scope.end_ns)));
        assert!(exported.contains("UDP"));
        assert_ne!(exported, expected);
        assert!(app.status.contains("frozen-scope.md"));
    }

    #[test]
    fn paged_topology_is_interactive_and_preserves_scope() {
        let dir = TempDir::new("pa-paged-topology");
        let fixture=Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        let app = &mut shared.local;
        app.switch_analysis(&ctx, inspector_ui::AnalysisMode::Topology);
        app.selection = Some((0.0, 1.1));
        test_protocol_filter(app, FilterPredicate::Protocol("UDP".into()));
        let before = (app.view, app.selection, app.packet_filters.clone());
        let wait_for_node=|shared:&mut SharedAnalyzer,frame:&mut eframe::Frame|{
            let deadline=Instant::now()+Duration::from_secs(5);
            loop{
                let output=run_shared(shared,&ctx,frame,vec![]);
                if let Some(rect)=visible_text(&output,|s|s=="demo-curl"){break rect.center();}
                assert!(Instant::now()<deadline,"no visible attributed node");
                std::thread::sleep(Duration::from_millis(4));
            }
        };
        let point=wait_for_node(&mut shared, &mut frame);
        let graph=shared.local.paged_map.current().unwrap();
        assert_eq!((graph.total_frames, graph.matched_frames_total),(6,1));
        assert!(!graph.edges.is_empty());
        assert!(shared.local.session.packets.is_empty());
        shared.local.switch_analysis(&ctx,inspector_ui::AnalysisMode::Connections);
        run_shared(&mut shared,&ctx,&mut frame,vec![]);
        shared.local.switch_analysis(&ctx,inspector_ui::AnalysisMode::Topology);
        let now=wait_for_node(&mut shared, &mut frame);
        let app = &shared.local;
        assert_eq!((app.view, app.selection, app.packet_filters.clone()), before);
        assert!((point-now).length()<1.0);
        for pressed in [true,false] {
            run_shared(&mut shared,&ctx,&mut frame,timeline_pointer(now,egui::PointerButton::Primary,pressed));
        }
        assert_ne!(shared.local.packet_filters,before.2);
        assert_eq!(shared.local.selection,before.1);
    }

    #[test]
    fn local_timeline_click_uses_filtered_histogram_and_scrolls_to_an_off_page_frame() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let dir = TempDir::new("pa-timeline-nearest");
        let fixture = dir.0.join("nearest.pcapng");
        let mut session = Session::new_live(SourceMetadata {
            backend: "timeline test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..320)
                    .map(|id| {
                        let data = if id % 2 == 0 {
                            synth_eth_ipv4_udp(50500, 88, &[])
                        } else {
                            synth_eth_ipv4_tcp(50500, 443, 0x10, 4096, &[])
                        };
                        Observation {
                            timestamp_ticks: Some(id * 100),
                            ticks_per_second: Some(1_000),
                            timestamp_offset_seconds: Some(1_700_000_000),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len: data.len() as u32,
                            data,
                        }
                    })
                    .collect(),
            )
            .unwrap();
        session.save_new(&fixture).unwrap();

        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        let app = &mut shared.local;
        app.view = (0.0, 1.0);
        app.follow_live = false;
        app.replay_active = true;
        app.playing = false;
        app.playhead = 0.12;
        app.replay_cursor = None;
        app.selected = None;
        app.drawer_open = false;
        app.inspector_embedded = true;
        test_protocol_filter(app, FilterPredicate::Protocol("TCP".into()));
        pump_local_until_idle(&mut shared, &ctx, &mut frame);
        assert_eq!(
            shared.local.viewport_provider.as_ref().unwrap().rows[0].packet_id,
            2
        );
        let source = timeline_ui::remote_timeline_frame(&ctx).unwrap();
        let context = source.context_buckets.as_ref().unwrap();
        let overlay = source.detail.as_ref().unwrap();
        assert_eq!(
            (context.start_ns, context.width_ns, context.bins),
            (overlay.start_ns, overlay.width_ns, overlay.bins)
        );
        assert!(context
            .protocols
            .iter()
            .any(|(p, bins)| p == "UDP" && bins.iter().sum::<usize>() > 0));
        assert!(overlay
            .protocols
            .iter()
            .any(|(p, bins)| p == "TCP" && bins.iter().sum::<usize>() > 0));
        assert!(!overlay.protocols.iter().any(|(p, _)| p == "UDP"));

        let draw_timeline = |app: &mut Analyzer, events| {
            let mut center = Pos2::ZERO;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 480.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let row = ui.available_rect_before_wrap();
                        let left = row.left() + timeline_ui::track_gutter(row.width());
                        // Frame #6 is at t=0.5 in the 0–1 s detail chart.
                        center = Pos2::new((left + row.right()) / 2.0, row.top() + 30.0);
                        app.timeline(ui, false);
                    });
                },
            );
            center
        };
        let click = |app: &mut Analyzer, offset| {
            let pos = draw_timeline(app, vec![]) + egui::vec2(offset, 0.0);
            for pressed in [true, false] {
                draw_timeline(
                    app,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                );
            }
        };
        // While replay is paused at 0.12 s the packet at 0.5 s has not
        // occurred yet. Even an exact click must not expose its bytes.
        click(&mut shared.local, 0.0);
        pump_local_until_idle(&mut shared, &ctx, &mut frame);
        assert_eq!(shared.local.selected,None);
        assert!(shared.local.viewport_provider.as_ref().unwrap().detail.is_none());
        // Advance far enough that frame 6 is now in the replay prefix,
        // but is no longer on the newest page. Keep the same 0–1 s viewport.
        shared.local.playhead=30.12;
        pump_local_until_idle(&mut shared,&ctx,&mut frame);
        assert!(!shared.local.viewport_provider.as_ref().unwrap().rows.iter().any(|r|r.packet_id==6));
        click(&mut shared.local, 13.0);
        pump_local_until_idle(&mut shared, &ctx, &mut frame);
        assert_eq!(shared.local.selected, None);

        click(&mut shared.local, 11.0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.local.selected.is_none() {
            run_shared(&mut shared, &ctx, &mut frame, vec![]);
            assert!(Instant::now() < deadline, "nearest frame did not arrive");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(shared.local.selected, Some(5));
        assert_eq!(shared.local.pending_scroll_to_selected, Some(5));
        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let app = &shared.local;
        assert_eq!(app.pending_scroll_to_selected, None);
        let provider = app.viewport_provider.as_ref().unwrap();
        assert_eq!(provider.rows[0].packet_id, 6);
        assert_eq!(provider.detail.as_ref().unwrap().row.packet_id, 6);
        assert_eq!(app.main_view, MainView::Packets);
        assert!(app.drawer_open);
        assert_eq!((app.playhead, app.replay_cursor), (30.12, None));
        assert!(rendered_texts(&output)
            .iter()
            .any(|text| text == "#6" || text == "6"));
    }

    #[test]
    fn paged_offline_pcap_eliminates_zero_match_bug_and_supports_full_filter_suite() {
        let dir = TempDir::new("pa-stage2b-pcap");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let ground = source::open(&fixture).unwrap();
        let total_frames = ground.packets.len() as u64;
        assert!(total_frames > 0);

        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        // Paged mode keeps 0 packets in the legacy in-memory Session.
        assert_eq!(shared.local.session.packets.len(), 0);
        // Ensure filter pane is shown so we verify the Build85 "0 帧匹配" fix directly.
        shared.local.filter_panel_open = true;

        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let texts = rendered_texts(&output);
        let expected_total_label = format!("{total_frames} 帧匹配");
        assert!(
            texts.iter().any(|t| t == &expected_total_label),
            "expected '{expected_total_label}' in filter pane, got: {texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t == "0 帧匹配"),
            "filter summary must never show fake 0 帧匹配"
        );
        let facets = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .protocol_facets_snapshot()
            .0
            .unwrap()
            .to_vec();
        assert!(!facets.is_empty());
        let facet_total: u64 = facets.iter().map(|(_, count, _)| *count).sum();
        assert_eq!(facet_total, total_frames);

        let ground_count = |filter: &PacketFilterSet| -> u64 {
            let query = FrameQuery {
                section: 0,
                scope: PageScope::Overall,
                protocol: ProtocolQuery::All,
                text: String::new(),
                filter: filter.clone(),
            };
            ground.with_frame_range(&query, 0.0, ground.duration() + 1.0, |range| {
                range.count() as u64
            })
        };

        let cases = [
            (
                "TCP",
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Protocol("TCP".into()),
                    }],
                )
                .unwrap(),
            ),
            (
                "tcp (lowercase)",
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Protocol("tcp".into()),
                    }],
                )
                .unwrap(),
            ),
            (
                "UDP",
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Protocol("UDP".into()),
                    }],
                )
                .unwrap(),
            ),
            (
                "NOT ARP",
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::IsNot,
                        predicate: FilterPredicate::Protocol("ARP".into()),
                    }],
                )
                .unwrap(),
            ),
            (
                "CIDR 192.0.2.0/24",
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Address {
                            direction: source::AddressDirection::Either,
                            matcher: "192.0.2.0/24".parse().unwrap(),
                        },
                    }],
                )
                .unwrap(),
            ),
            (
                "Port 80..=443",
                PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Port {
                            direction: source::AddressDirection::Either,
                            range: 80..=443,
                        },
                    }],
                )
                .unwrap(),
            ),
        ];

        for (label, filter) in cases {
            let expected = if label == "tcp (lowercase)" {
                // `packet_filter` in-memory is case-sensitive on Protocol label while
                // SQLite paged-history uses COLLATE NOCASE; compare against canonical "TCP".
                ground_count(
                    &PacketFilterSet::new(
                        FilterMode::All,
                        vec![FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::Protocol("TCP".into()),
                        }],
                    )
                    .unwrap(),
                )
            } else {
                ground_count(&filter)
            };
            shared.local.apply_packet_filters(filter);
            let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
            let provider = shared.local.viewport_provider.as_ref().unwrap();
            assert_eq!(
                provider.local_packet_count(),
                Some(expected),
                "SQLite count mismatch for {label}"
            );
            assert!(
                provider.filter_error.is_none(),
                "unexpected filter_error for {label}"
            );
            let texts = rendered_texts(&output);
            let summary = format!("命中 {expected} / {total_frames} 帧");
            assert!(
                texts.iter().any(|t| t == &summary),
                "expected '{summary}' for {label}, got: {texts:?}"
            );
            if expected > 0 {
                assert!(!provider.rows.is_empty(), "expected rows for {label}");
                // Verify byte-exact detail matches ground truth.
                let first_row = provider.rows[0].clone();
                let idx = (first_row.packet_id - 1) as usize;
                shared
                    .local
                    .viewport_provider
                    .as_mut()
                    .unwrap()
                    .select(&first_row)
                    .unwrap();
                shared.local.activate_frame(idx);
                let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
                let detail = shared
                    .local
                    .viewport_provider
                    .as_ref()
                    .unwrap()
                    .detail
                    .as_ref()
                    .expect("detail fetched");
                assert_eq!(detail.raw, ground.raw(idx).unwrap());
                shared.local.drawer_open = false;
            }
        }

        // An unindexed decoded field fails closed honestly without silently broadening.
        let unsupported = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: crate::source::packet_filter::DecodedField::TlsSni.predicate("", "server.example"),
            }],
        )
        .unwrap();
        shared.local.apply_packet_filters(unsupported);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let provider = shared.local.viewport_provider.as_ref().unwrap();
        assert!(provider.filter_error.is_some());
        assert!(provider.error.is_none());

        // "全部报文" view still works and shows unfiltered rows even with unsupported filter.
        ctx.data_mut(|d| {
            d.insert_temp(
                egui::Id::new(("show-all-packets", shared.local.session_generation)),
                true,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let _ = run_shared(&mut shared, &ctx, &mut frame, Vec::new());
            if !shared
                .local
                .viewport_provider
                .as_ref()
                .unwrap()
                .rows
                .is_empty()
            {
                break;
            }
            assert!(Instant::now() < deadline, "show_all did not load rows");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .rows
            .is_empty());
        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();
    }

    #[test]
    fn paged_offline_provenance_legend_timeline_parity_and_remote_switch_work() {
        let dir = TempDir::new("pa-stage2b-parity");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        shared.local.timeline_tracks_expanded = true;
        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let texts = rendered_texts(&output);

        // Real offline format ("pcap", NOT "live") and footer shows "离线查看" (NOT "录制结束").
        assert_eq!(shared.local.session.format(), "pcap");
        assert!(
            texts.iter().any(|t| t == "离线查看"),
            "expected '离线查看' in footer, got: {texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t == "录制结束"),
            "offline paged file must never display '录制结束'"
        );

        // Protocol color legend populated from provider.overview.
        assert!(
            texts.iter().any(|t| t == "TCP" || t == "UDP"),
            "expected protocol legend dot labels, got: {texts:?}"
        );

        // Timeline parity helpers: duration, replay, focus_selection, selected marker.
        let duration = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .bounds
            .duration_seconds();
        assert!(duration > 0.0);
        assert!(shared.local.can_replay());
        assert_eq!(shared.local.captured_latest_endpoint(), None);
        assert!((shared.local.overview_end() - duration).abs() < 1e-6);

        shared.local.selection = Some((duration * 0.2, duration * 0.6));
        shared.local.focus_selection();
        assert!(
            shared.local.view.1 - shared.local.view.0 < duration,
            "focus_selection must zoom into selection using provider bounds, view={:?}, duration={duration}",
            shared.local.view
        );
        shared.local.previous_view();

        // Dismiss replay resets playhead to provider duration (not 0.0).
        shared.local.replay_active = true;
        shared.local.playhead = duration * 0.1;
        shared.local.dismiss_timeline_replay();
        assert!(!shared.local.replay_active);
        assert!((shared.local.playhead - duration).abs() < 1e-6);

        // Selected-frame timeline marker works even though session.packets is empty.
        let first_row = shared.local.viewport_provider.as_ref().unwrap().rows[0].clone();
        shared.local.selected = Some((first_row.packet_id - 1) as usize);
        let selected_t = shared.local.selected_timeline_time((0.0, duration + 1.0));
        assert!(selected_t.is_some());

        // Switching to "远端" must NOT silently reset `remote.open = false`.
        shared.local.remote.open = true;
        let _ = run_shared(&mut shared, &ctx, &mut frame, Vec::new());
        let _ = run_shared(&mut shared, &ctx, &mut frame, Vec::new());
        assert!(
            shared.local.remote.open,
            "switching to 远端 must persist without silent reset"
        );

        // Switching back to "本机" restores local paged workbench intact.
        shared.local.remote.open = false;
        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let texts = rendered_texts(&output);
        assert!(texts.iter().any(|t| t == "离线查看"));
        assert!(shared
            .local
            .viewport_provider
            .as_ref()
            .is_some_and(|p| p.is_local()));

        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();
    }

    #[test]
    fn attributed_and_multi_section_pcapng_open_switch_filter_and_save_byte_exact() {
        let dir = TempDir::new("pa-stage2b-pcapng");

        // 1. Offline attributed PCAPNG: format == "pcapng", process filter works, save exact!
        let attributed_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let attributed_bytes = std::fs::read(&attributed_path).unwrap();
        let (mut shared, ctx, mut frame) =
            open_local_paged(&attributed_path, Some(dir.0.join("cache-attr")));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let output = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        assert_eq!(shared.local.session.format(), "pcapng");
        assert!(rendered_texts(&output).iter().any(|t| t == "离线查看"));
        assert_eq!(
            shared
                .local
                .viewport_provider
                .as_ref()
                .unwrap()
                .local_frame_count(),
            7
        );

        let proc_filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName("demo-curl".into()),
            }],
        )
        .unwrap();
        shared.local.apply_packet_filters(proc_filter);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let matched = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .local_packet_count()
            .unwrap();
        assert!(
            matched > 0,
            "expected demo-curl frames in offline attributed PCAPNG"
        );
        assert!(shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .filter_error
            .is_none());

        let exported_attr = dir.0.join("exported_attr.pcapng");
        shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .save_local_original(&exported_attr)
            .unwrap();
        assert_eq!(std::fs::read(&exported_attr).unwrap(), attributed_bytes);
        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();

        // 2. Multi-section PCAPNG (concatenating two PCAPNG sections produces a valid
        //    2-section PCAPNG!).
        let mut multi_bytes = attributed_bytes.clone();
        multi_bytes.extend_from_slice(&attributed_bytes);
        let multi_path = dir.0.join("multi_section.pcapng");
        std::fs::write(&multi_path, &multi_bytes).unwrap();

        let (mut shared, ctx, mut frame) =
            open_local_paged(&multi_path, Some(dir.0.join("cache-multi")));
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let sections_len = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .local_sections
            .len();
        assert_eq!(sections_len, 2);
        assert_eq!(shared.local.session.sections, vec![0, 1]);
        assert_eq!(
            shared
                .local
                .viewport_provider
                .as_ref()
                .unwrap()
                .local_frame_count(),
            7
        );

        // Switch to section 1 and verify rows & count load cleanly.
        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .select_local_section(1)
            .unwrap();
        shared.local.session.select_section(1);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let provider = shared.local.viewport_provider.as_ref().unwrap();
        assert_eq!(provider.local_section(), Some(1));
        assert_eq!(provider.local_frame_count(), 7);
        assert_eq!(provider.rows.len(), 7);
        assert!(provider.rows.iter().all(|r| r.local_section == Some(1)));

        let exported_multi = dir.0.join("exported_multi.pcapng");
        provider.save_local_original(&exported_multi).unwrap();
        assert_eq!(std::fs::read(&exported_multi).unwrap(), multi_bytes);
        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();
    }

    #[test]
    fn paged_mode_embedded_inspector_and_keyboard_navigation_work() {
        let dir = TempDir::new("pa-stage2b-kbd");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let ground = source::open(&fixture).unwrap();
        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        shared.local.inspector_embedded = true;
        shared.local.switch_to_packets(&ctx);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);

        let key_press = |key| {
            vec![egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }]
        };

        // ArrowDown selects first row, second ArrowDown advances to second row.
        let _ = run_shared(
            &mut shared,
            &ctx,
            &mut frame,
            key_press(egui::Key::ArrowDown),
        );
        let first_selected = shared.local.selected.expect("ArrowDown selects row 0");
        let expected_first =
            (shared.local.viewport_provider.as_ref().unwrap().rows[0].packet_id - 1) as usize;
        assert_eq!(first_selected, expected_first);

        let _ = run_shared(
            &mut shared,
            &ctx,
            &mut frame,
            key_press(egui::Key::ArrowDown),
        );
        let second_selected = shared.local.selected.expect("ArrowDown selects row 1");
        let expected_second =
            (shared.local.viewport_provider.as_ref().unwrap().rows[1].packet_id - 1) as usize;
        assert_eq!(second_selected, expected_second);

        // Enter opens embedded Inspector and populates byte-exact DetailSnapshot.
        let _ = run_shared(&mut shared, &ctx, &mut frame, key_press(egui::Key::Enter));
        assert!(shared.local.drawer_open);
        let deadline = Instant::now() + Duration::from_secs(5);
        while shared.local.detail_snapshot.is_none() {
            let _ = run_shared(&mut shared, &ctx, &mut frame, Vec::new());
            assert!(
                Instant::now() < deadline,
                "embedded inspector did not load detail snapshot"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let snap = shared.local.detail_snapshot.as_ref().unwrap();
        assert_eq!(snap.index, second_selected);
        assert_eq!(
            snap.raw.as_ref().unwrap().as_slice(),
            ground.raw(second_selected).unwrap().as_slice()
        );
        assert!(!snap.layers.is_empty());

        // Escape closes embedded Inspector.
        let _ = run_shared(&mut shared, &ctx, &mut frame, key_press(egui::Key::Escape));
        assert!(!shared.local.drawer_open);

        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();
    }

    #[test]
    fn paged_mode_populates_sqlite_analytics_tabs_and_same_flow_neighbors() {
        let dir = TempDir::new("pa-stage3-analytics");

        // 1. Process attribution, main endpoints, Protocol Hierarchy & Diagnostics on coursework fixture.
        let attr_fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let (mut shared, ctx, mut frame) =
            open_local_paged(&attr_fixture, Some(dir.0.join("cache-attr")));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        assert_eq!(shared.local.session.packets.len(), 0);
        shared.local.switch_to_packets(&ctx);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);

        shared
            .local
            .switch_analysis(&ctx, inspector_ui::AnalysisMode::Connections);
        // Both views stay accessible. Switch using the same control as a
        // desktop user, then exercise cached analytics and frozen reports.
        let details = run_shared(&mut shared, &ctx, &mut frame, vec![]);
        assert!(visible_text(&details, |text| text == "双向连接").is_some());
        let summary = visible_text(&details, |text| text == "统计").expect("summary toggle").center();
        for pressed in [true, false] {
            run_shared(&mut shared, &ctx, &mut frame, timeline_pointer(summary, egui::PointerButton::Primary, pressed));
        }
        assert!(shared.local.diagnostics_summary);
        let conn_out = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let analytics = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .local_analytics_snapshot()
            .0
            .expect("SQLite analytics populated")
            .clone();
        assert!(!analytics.processes.is_empty());
        let conn_texts = rendered_texts(&conn_out);
        for label in ["主要端点", "协议分布", "捕获质量"] {
            assert!(conn_texts.iter().any(|t| t == label));
        }
        for label in ["双向连接", "协议事务", "异常诊断"] {
            assert!(!conn_texts.iter().any(|t| t == label));
        }
        assert!(!analytics.endpoints.is_empty());
        assert!(conn_texts
            .iter()
            .any(|t| t.contains("主要端点 · 按字节排序")));
        assert!(
            conn_texts
                .iter()
                .any(|t| t == &analytics.endpoints[0].address),
            "expected top endpoint '{}' in rendered texts",
            analytics.endpoints[0].address
        );

        // Transactions tab renders protocol hierarchy breakdown from protocol_facets.
        shared
            .local
            .switch_analysis(&ctx, inspector_ui::AnalysisMode::Transactions);
        let tx_out = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let tx_texts = rendered_texts(&tx_out);
        assert!(tx_texts.iter().any(|t| t.contains("协议层级统计")));
        assert!(
            tx_texts.iter().any(|t| t.contains("字节占比")),
            "expected byte share percentage in protocol hierarchy tab"
        );

        // Diagnostics tab renders exact/sampled diagnostic summary cards.
        shared
            .local
            .switch_analysis(&ctx, inspector_ui::AnalysisMode::Diagnostics);
        let diag_out = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let diag_texts = rendered_texts(&diag_out);
        assert!(diag_texts.iter().any(|t| t == "截断帧数"));
        assert!(diag_texts.iter().any(|t| t == "部分解析帧数"));
        assert!(diag_texts.iter().any(|t| t == "校验和异常采样"));

        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();

        // 2. Same-flow neighbors & Inspector jump on demo_traffic.pcap in local paged mode.
        let demo_fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let ground = source::open(&demo_fixture).unwrap();
        let (mut shared, ctx, mut frame) =
            open_local_paged(&demo_fixture, Some(dir.0.join("cache-demo")));
        assert_eq!(shared.local.session.packets.len(), 0);
        shared.local.inspector_embedded = true;
        shared.local.switch_to_packets(&ctx);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);

        // Find an IP/TCP or IP/UDP packet in the loaded paged rows.
        let anchor_row = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .find(|r| r.source_ip.is_some() && r.destination_ip.is_some() && packet_list::is_stream_protocol(&r.protocol))
            .expect("demo_traffic.pcap has IP rows")
            .clone();
        let anchor_id = anchor_row.packet_id;
        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .select(&anchor_row)
            .unwrap();
        shared.local.activate_frame((anchor_id - 1) as usize);

        // Merely viewing the raw frame should not query nearby traffic.
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        assert!(matches!(
            shared.local.viewport_provider.as_ref().unwrap().local_flow_snapshot(anchor_id),
            (None, false)
        ));
        shared.local.pending_open_stream_disclosure = true;
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let neighbors = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .local_flow_snapshot(anchor_id)
            .0
            .expect("SQLite same-flow neighbors cached")
            .to_vec();
        assert!(
            neighbors.iter().any(|r| r.packet_id == anchor_id),
            "same-flow results should include the selected anchor frame #{anchor_id}"
        );

        // Verify jumping directly to a neighbor (or another frame) loads its exact bytes from SQLite.
        let target_id = neighbors
            .iter()
            .find(|r| r.packet_id != anchor_id)
            .map_or(1, |r| r.packet_id);
        shared
            .local
            .open_inspector_frame((target_id - 1) as usize, true);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);
        let snap = shared
            .local
            .detail_snapshot
            .as_ref()
            .expect("target frame detail loaded in Inspector");
        assert_eq!(snap.index, (target_id - 1) as usize);
        assert_eq!(
            snap.raw.as_ref().unwrap().as_slice(),
            ground.raw((target_id - 1) as usize).unwrap().as_slice()
        );

        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();
    }

    #[test]
    fn paged_mode_selection_export_writes_valid_filtered_pcapng_and_reopens_cleanly() {
        let dir = TempDir::new("pa-stage3-export");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let ground = source::open(&fixture).unwrap();
        let total_frames = ground.packets.len() as u64;
        assert!(total_frames > 1);

        let (mut shared, ctx, mut frame) = open_local_paged(&fixture, Some(dir.0.join("cache")));
        assert_eq!(shared.local.session.packets.len(), 0);
        shared.local.switch_to_packets(&ctx);
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);

        // Without selection, export is blocked.
        assert!(shared.local.selection_export_blocker().is_some());

        // Apply a protocol filter (TCP) and a time selection covering the full recording.
        let tcp_filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        shared.local.apply_packet_filters(tcp_filter);
        let duration = shared.local.timeline_duration();
        shared.local.selection = Some((0.0, duration + 0.001));
        let _ = pump_local_until_idle(&mut shared, &ctx, &mut frame);

        let expected_tcp = shared
            .local
            .viewport_provider
            .as_ref()
            .unwrap()
            .local_packet_count()
            .expect("exact TCP count in selection");
        assert!(
            expected_tcp > 0 && expected_tcp < total_frames,
            "expected filtered subset (0 < {expected_tcp} < {total_frames})"
        );
        assert_eq!(shared.local.selection_export_blocker(), None);

        // Prepare and run background selection export to a fresh PCAPNG file.
        let export = shared
            .local
            .prepare_selection_export()
            .expect("local paged selection export prepared");
        assert_eq!(export.selection.count, expected_tcp as usize);
        assert_eq!(export.source.extension(), "pcapng");

        let dest = dir.0.join("tcp-selection.pcapng");
        shared
            .local
            .start_selection_export(export, dest.clone(), &ctx);
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.local.selection_export_rx.is_some() {
            let _ = run_shared(&mut shared, &ctx, &mut frame, Vec::new());
            assert!(
                Instant::now() < deadline,
                "local paged selection export did not finish in time"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let expected_prefix = format!("已导出 {expected_tcp} 帧到 ");
        assert!(
            shared.local.status.starts_with(&expected_prefix),
            "unexpected status: {}",
            shared.local.status
        );

        // Reopen the exported PCAPNG via protocol-analyzer-core and verify frames & raw bytes.
        let reopened = source::open(&dest).expect("exported selection PCAPNG reopens cleanly");
        assert_eq!(reopened.format(), "pcapng");
        assert_eq!(reopened.packets.len(), expected_tcp as usize);
        let ground_tcp_raws: Vec<Vec<u8>> = (0..ground.packets.len())
            .filter(|&i| ground.packets[i].protocol.eq_ignore_ascii_case("TCP"))
            .map(|i| ground.raw(i).unwrap())
            .collect();
        let reopened_raws: Vec<Vec<u8>> = (0..reopened.packets.len())
            .map(|i| reopened.raw(i).unwrap())
            .collect();
        assert_eq!(reopened_raws, ground_tcp_raws);

        // Safety checks: cannot overwrite existing file, cannot write inside cache store dir.
        let provider = shared.local.viewport_provider.as_ref().unwrap();
        let scope = provider
            .selection_scope(
                (0.0, duration + 0.001),
                crate::remote::range_view::Filter::default(),
                None,
            )
            .unwrap();
        assert!(
            provider
                .export_local_selection(scope.clone(), &dest)
                .is_err(),
            "export must never clobber an existing file"
        );
        let inside_store = provider
            .local_store_dir()
            .expect("local store dir")
            .join("forbidden.pcapng");
        assert!(
            provider
                .export_local_selection(scope, &inside_store)
                .is_err(),
            "export must refuse paths inside the paged cache store directory"
        );

        shared
            .local
            .viewport_provider
            .as_mut()
            .unwrap()
            .join_local_worker();
    }
}

#[test]
fn demo_banner_renders_on_builtin_demo_and_dismisses_cleanly() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.initial_placement_pending = false;
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, size: Vec2, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                focused: true,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let wide = render(&mut app, Vec2::new(1440.0, 900.0), Vec::new());
    let has_banner = |output: &egui::FullOutput| {
        output.shapes.iter().any(|shape| {
            matches!(
                &shape.shape,
                egui::Shape::Text(text) if text.galley.text().starts_with("正在查看演示流量")
            )
        })
    };
    assert!(has_banner(&wide), "demo startup should display banner");
    // Narrow 780x560 @ 130% logical viewport must also render banner without clipping the close button.
    let narrow_size = Vec2::new(780.0, 560.0) / 1.3;
    let narrow = render(&mut app, narrow_size, Vec::new());
    assert!(has_banner(&narrow));
    let close_pos = narrow
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "×" && text.pos.y < 80.0 => {
                let rect = text.galley.rect.translate(text.pos.to_vec2());
                (rect.right() <= narrow_size.x).then_some(rect.center())
            }
            _ => None,
        })
        .expect("demo banner close button visible in narrow viewport");
    let _ = render(
        &mut app,
        narrow_size,
        vec![
            egui::Event::PointerMoved(close_pos),
            egui::Event::PointerButton {
                pos: close_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: close_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    assert!(app.demo_banner_dismissed);
    let after = render(&mut app, Vec2::new(1440.0, 900.0), Vec::new());
    assert!(!has_banner(&after), "dismissed banner must stay hidden");
}

#[test]
fn packet_list_keeps_its_header_during_filtering_and_clears_an_empty_result() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    app.load(source::sample(), String::new());
    app.selection = Some((0.0, 1.0));
    app.rebuild_filter();
    let range = app.selection;
    let original = app.filtered_page(0, 20);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(850.0, 600.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let header = |output: &egui::FullOutput| visible_text(output, |text| text == "帧号").unwrap();
    let populated = render(&mut app, vec![]);
    let populated_header = header(&populated);
    assert!(!original.is_empty());

    test_text_filter(&mut app, "no-matching-packet");
    app.rebuild_filter();
    assert_eq!(app.filtered_len(), 0);
    app.pending_frame_query = Some(app.frame_query(PageScope::Overall));
    let pending = render(&mut app, vec![]);
    let pending_status = visible_text(&pending, |text| text == "筛选中…").unwrap();
    assert_eq!(header(&pending), populated_header);
    assert!(pending_status.top() > populated_header.bottom());
    app.pending_frame_query = None;

    let empty = render(&mut app, vec![]);
    let empty_status = visible_text(&empty, |text| text == "当前筛选无匹配报文").unwrap();
    assert_eq!(header(&empty), populated_header);
    assert!(empty_status.top() > populated_header.bottom());
    let clear = visible_text(&empty, |text| text == "清除筛选").unwrap();
    for pressed in [true, false] {
        render(
            &mut app,
            timeline_pointer(clear.center(), egui::PointerButton::Primary, pressed),
        );
    }
    let restored = render(&mut app, vec![]);
    assert_eq!(header(&restored), populated_header);
    assert!(visible_text(&restored, |text| text == "#1").is_some());
    assert!(!app.has_active_packet_filters());
    assert_eq!(app.selection, range);
    assert_eq!(app.filtered_page(0, 20), original);
}

#[test]
fn active_filter_chip_bar_removes_single_rule_and_clears_all_above_packet_list() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(source::sample(), "sample".into());
    let udp = FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("UDP".into()),
    };
    let tcp = FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    };
    let port = FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Port {
            direction: source::AddressDirection::Either,
            range: 53..=53,
        },
    };
    let protos = PacketFilterSet::from_rows(vec![vec![udp], vec![tcp]]).unwrap();
    let port_filter = PacketFilterSet::from_rows(vec![vec![port]]).unwrap();
    app.apply_packet_filters(protos.intersect(&port_filter));
    assert_eq!(
        packet_filter_ui::active_filter_count(&app.packet_filters),
        3
    );

    test_packet_page(&ctx, &mut app);
    let mut frame = eframe::Frame::_new_kittest();
    let size = Vec2::new(1280.0, 800.0);
    let mut render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                focused: true,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let output = render(&mut app, Vec::new());
    let find_text = |out: &egui::FullOutput, predicate: &dyn Fn(&str) -> bool| {
        out.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if predicate(text.galley.text()) => {
                Some(text.galley.rect.translate(text.pos.to_vec2()).center())
            }
            _ => None,
        })
    };
    assert!(
        find_text(&output, &|t| t == "筛选 (3)").is_some(),
        "segmented header should display active filter count badge"
    );
    let port_chip = find_text(&output, &|t| t == "端口: 53  ×")
        .expect("active filter banner should display a humanized port chip");
    let filter_tab = find_text(&output, &|t| t == "筛选 (3)").unwrap();
    assert!(port_chip.y > filter_tab.y, "the banner is below navigation");
    let mut click = |app: &mut Analyzer, pos: Pos2| {
        let _ = render(
            app,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        render(app, Vec::new())
    };
    let after_single = click(&mut app, port_chip);
    assert_eq!(
        packet_filter_ui::active_filter_count(&app.packet_filters),
        2,
        "clicking a single chip removes only that rule"
    );
    assert!(
        find_text(&after_single, &|t| t == "筛选 (2)").is_some(),
        "segmented header count updates immediately"
    );
    let clear_pos = find_text(&after_single, &|t| t == "清空")
        .expect("active filter bar should include one-click clear button");
    let _ = click(&mut app, clear_pos);
    assert!(
        app.packet_filters.is_empty(),
        "clicking 清除筛选 clears all packet filters"
    );
}

#[test]
fn right_pane_segmented_tabs_switch_between_conditions_and_packets() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(source::sample(), "sample".into());
    app.main_view = MainView::Topology;
    let mut frame = eframe::Frame::_new_kittest();
    let size = Vec2::new(780.0, 560.0);
    let mut render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                focused: true,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let initial = render(&mut app, Vec::new());
    let packets_tab = initial
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text()=="报文" => {
                let rect = text.galley.rect.translate(text.pos.to_vec2());
                (rect.right() <= size.x).then_some(rect.center())
            }
            _ => None,
        })
        .expect("segmented packets tab with live count must fit at 780x560");
    let _ = render(
        &mut app,
        vec![
            egui::Event::PointerMoved(packets_tab),
            egui::Event::PointerButton {
                pos: packets_tab,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: packets_tab,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    assert!(workbench_integration::packets(&ctx, app.session_generation));
}

#[test]
fn embedded_inspector_spans_full_bottom_width_with_side_by_side_tree_and_hex() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(source::sample(), "sample".into());
    app.inspector_embedded = true;
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    test_packet_page(&ctx, &mut app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, size: Vec2| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                focused: true,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let find_text = |output: &egui::FullOutput, needle: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == needle => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible text {needle:?}"))
    };

    // 1. Wide / standard window (>= 960pt): embedded Inspector docks below navigation on the right
    //    with raw bytes collapsed into the bottom pull-up bar by default.
    let wide_size = Vec2::new(1280.0, 800.0);
    let _ = run(&mut app, wide_size);
    let wide = run(&mut app, wide_size);
    let wide_header = wide
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("#1 · ") => {
                Some(text.galley.rect.translate(text.pos.to_vec2()))
            }
            _ => None,
        })
        .expect("missing wide embedded inspector header pill");
    assert!(
        wide_header.top() > 200.0 && wide_header.left() > 750.0,
        "wide embedded inspector must dock on the right below the full-width timeline: {wide_header:?}"
    );
    let wide_close = find_text(&wide, "关闭");
    assert!(
        wide_close.right() > 1180.0 && (wide_close.center().y - wide_header.center().y).abs() < 6.0,
        "wide right-docked embedded header controls must align on the top right: close={wide_close:?}"
    );
    let wide_tree = find_text(&wide, "协议字段");
    let wide_expand_hint = find_text(&wide, "点击展开");
    assert!(
        wide_expand_hint.bottom() > 748.0 && wide_expand_hint.top() > wide_tree.bottom() + 120.0,
        "collapsed raw-bytes pull-up bar must sit at the bottom of the floating inspector card giving full vertical space to fields: tree={wide_tree:?}, hint={wide_expand_hint:?}"
    );
    assert!(
        !wide.shapes.iter().any(
            |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "Hex")
        ),
        "Hex dump must stay collapsed by default"
    );

    // 2. Compact window (< 960pt): embedded Inspector docks as a generous full-width
    //    bottom TopBottomPanel, still keeping raw bytes collapsed at the bottom.
    let compact_size = Vec2::new(920.0, 640.0);
    let _ = run(&mut app, compact_size);
    let compact = run(&mut app, compact_size);
    let compact_header = compact
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("#1 · ") => {
                Some(text.galley.rect.translate(text.pos.to_vec2()))
            }
            _ => None,
        })
        .expect("missing compact embedded inspector header pill");
    assert!(
        compact_header.top() > 260.0 && compact_header.left() < 100.0,
        "compact embedded inspector must dock full-width at the bottom: {compact_header:?}"
    );
    let compact_close = find_text(&compact, "关闭");
    assert!(
        compact_close.right() > 820.0
            && (compact_close.center().y - compact_header.center().y).abs() < 6.0,
        "bottom embedded inspector header must span full 920pt window width: close={compact_close:?}"
    );
    let compact_expand_hint = find_text(&compact, "点击展开");
    assert!(
        compact_expand_hint.bottom() > 588.0,
        "collapsed raw-bytes pull-up bar must sit at the bottom of the bottom floating inspector card: {compact_expand_hint:?}"
    );
}

#[test]
fn settings_storage_tab_displays_paged_cache_usage_and_clears_slots() {
    use protocol_analyzer_paged_history::cache::{inspect_cache, open_or_build, CachePolicy};
    let temp = std::env::temp_dir().join(format!("pa-settings-cache-test-{}-{}",
        std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut directory = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory.create(&temp).unwrap();
    let cache_root = temp.join("history-v3");
    let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
    let pcap_a = temp.join("a.pcap");
    let pcap_b = temp.join("b.pcap");
    std::fs::write(&pcap_a, fixture).unwrap();
    std::fs::write(&pcap_b, fixture).unwrap();
    drop(open_or_build(&pcap_a, &cache_root, CachePolicy::default()).unwrap());
    drop(open_or_build(&pcap_b, &cache_root, CachePolicy::default()).unwrap());
    assert_eq!(inspect_cache(&cache_root).unwrap().slots, 2);

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.local_cache_root_override = Some(Some(cache_root.clone()));

    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(470.0, 360.0));
    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.paged_cache_settings(ui);
                });
            },
        )
    };

    let has_text = |output: &egui::FullOutput, predicate: &dyn Fn(&str) -> bool| {
        output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => predicate(text.galley.text()),
            _ => false,
        })
    };
    let render_until = |app: &mut Analyzer, predicate: &dyn Fn(&str) -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let output = render(app, Vec::new());
            if has_text(&output, predicate) || std::time::Instant::now() >= deadline {
                return output;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    let initial = render_until(&mut app, &|t| {
        t.starts_with("2 份录制 · ") && t.ends_with("/ 上限 5 份 · 2 GiB")
    });
    assert!(has_text(&initial, &|t| t == "索引缓存"));
    assert!(has_text(&initial, &|t| {
        t.starts_with("2 份录制 · ") && t.ends_with("/ 上限 5 份 · 2 GiB")
    }));

    let click_clear = |app: &mut Analyzer, output: &egui::FullOutput, done: &dyn Fn(&str) -> bool| {
        let pos = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "清空缓存" => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("清空缓存 button must be visible");
        let _ = render(
            app,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        let _ = render(
            app,
            vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        render_until(app, done)
    };

    let cleared = click_clear(&mut app, &initial, &|t| t.contains("已清空 2 份离线分页缓存"));
    assert_eq!(inspect_cache(&cache_root).unwrap().slots, 0);
    assert!(app.status.contains("已清空 2 份离线分页缓存"));
    assert!(has_text(&cleared, &|t| {
        t == "0 份录制 · 0.0 MB / 上限 5 份 · 2 GiB"
    }));
    assert!(has_text(&cleared, &|t| t.contains("已清空 2 份离线分页缓存")));

    let empty_again = click_clear(&mut app, &cleared, &|t| t.contains("离线分页缓存已为空"));
    assert!(app.status.contains("离线分页缓存已为空"));
    assert!(has_text(&empty_again, &|t| t.contains("离线分页缓存已为空")));

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn settings_remote_tab_renders_and_updates_config_from_both_workspaces() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.show_settings = true;
    settings::select_topic(&ctx, settings::Topic::Remote);

    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 520.0));
    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| {
                let mut open = app.show_settings;
                settings::show_window(ctx, &mut open, |ui, topic| match topic {
                    settings::Topic::Remote => app.remote_settings(ui),
                    _ => {}
                });
                app.show_settings = open;
            },
        )
    };

    fn collect_texts(shapes: &[egui::epaint::ClippedShape], out: &mut Vec<String>) {
        fn visit(shape: &egui::Shape, out: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
                egui::Shape::Vec(children) => {
                    for child in children {
                        visit(child, out);
                    }
                }
                _ => {}
            }
        }
        for clipped in shapes {
            visit(&clipped.shape, out);
        }
    }
    let has_text = |output: &egui::FullOutput, needle: &str| {
        let mut texts = Vec::new();
        collect_texts(&output.shapes, &mut texts);
        texts.iter().any(|t| t.contains(needle))
    };

    for is_remote in [false, true] {
        app.remote.open = is_remote;
        let _ = render(&mut app, Vec::new());
        let out = render(&mut app, Vec::new());
        assert!(
            has_text(&out, "远端"),
            "tab visible when remote={is_remote}"
        );
        assert!(
            has_text(&out, "标签名称"),
            "标签名称 field visible when remote={is_remote}"
        );
        assert!(
            has_text(&out, "SSH 主机"),
            "SSH 主机 field visible when remote={is_remote}"
        );
        assert!(
            has_text(&out, "SSH 端口"),
            "SSH 端口 field visible when remote={is_remote}"
        );
        assert!(
            has_text(&out, "高级连接选项"),
            "高级连接选项 collapsible section visible when remote={is_remote}"
        );
        assert!(
            !has_text(&out, "采集代理路径"),
            "采集代理路径 stays tucked inside 高级连接选项 by default when remote={is_remote}"
        );
        assert!(
            has_text(&out, "保存配置"),
            "保存配置 button visible when remote={is_remote}"
        );
    }

    // Expanding 高级连接选项 reveals 采集代理路径 and 状态目录.
    let out = render(&mut app, Vec::new());
    let adv_pos = out
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "高级连接选项" => {
                Some(text.galley.rect.translate(text.pos.to_vec2()).center())
            }
            _ => None,
        })
        .expect("高级连接选项 toggle");
    let _ = render(
        &mut app,
        vec![
            egui::Event::PointerMoved(adv_pos),
            egui::Event::PointerButton {
                pos: adv_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    let _ = render(
        &mut app,
        vec![egui::Event::PointerButton {
            pos: adv_pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }],
    );
    let expanded = render(&mut app, Vec::new());
    assert!(has_text(&expanded, "采集代理路径"));
    assert!(has_text(&expanded, "状态目录"));

    // Apply a custom config and verify Settings reflects it.
    let updated = crate::remote::config::RemoteConfig {
        host: "lab@2001:db8::9".into(),
        port: Some(2202),
        agent_bin: "/opt/pa/protocol-analyzer-agent".into(),
        state_dir: "/var/run/pa".into(),
        strict_host_key: true,
        auto_connect: true,
        live_tail_frames: crate::remote::config::DEFAULT_LIVE_TAIL_FRAMES,
        ssh_identity: String::new(),
        service_start_command: String::new(),
    };
    app.remote.apply_config(updated.clone(), false).unwrap();
    assert_eq!(app.remote.config(), &updated);
    assert_eq!(app.remote.configured_host(), "lab@2001:db8::9");
    let _ = render(&mut app, Vec::new());
    let out = render(&mut app, Vec::new());
    assert!(has_text(&out, "lab@2001:db8::9"));
    assert!(has_text(&out, "2202"));
}

#[test]
fn live_follow_toolbar_button_keeps_fixed_position_across_toggle_and_selection() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    theme::install_numeric_font(&ctx);
    ctx.set_style(style);

    let mut app = test_app();
    let source = SourceMetadata {
        backend: "live toolbar fixture".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(source).unwrap();
    let data = source::sample().raw(0).unwrap();
    session
        .append_live(vec![
            Observation {
                timestamp_ticks: Some(1_000_000),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data: data.clone(),
            },
            Observation {
                timestamp_ticks: Some(5_000_000),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            },
        ])
        .unwrap();
    app.load(session, "live".into());
    app.remote_appending = true;
    app.follow_latest();

    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1100.0, 200.0));
    let render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.timeline_controls(ui);
                });
            },
        )
    };
    let text_rect = |out: &egui::FullOutput, label: &str| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible label {label:?}"))
    };

    let _ = render(&mut app);
    let following_out = render(&mut app);
    let follow_rect = text_rect(&following_out, "跟随最新");

    // Pause live-follow: button changes to "回到最新" and must NOT jump horizontally or wrap.
    app.follow_live = false;
    let _ = render(&mut app);
    let paused_out = render(&mut app);
    let return_rect = text_rect(&paused_out, "回到最新");
    let status_rect = text_rect(&paused_out, "历史视窗");

    assert!(
        (follow_rect.center().x - return_rect.center().x).abs() < 1.5,
        "follow/return button jumped horizontally: follow={follow_rect:?} return={return_rect:?}"
    );
    assert!(
        (follow_rect.center().y - return_rect.center().y).abs() < 1.5,
        "follow/return button wrapped vertically: follow={follow_rect:?} return={return_rect:?}"
    );
    assert!(
        status_rect.left() > return_rect.right(),
        "status caption must appear AFTER the button: return={return_rect:?} status={status_rect:?}"
    );

    // Creating a selection must NOT shift the "回到最新" button horizontally.
    app.selection = Some((1.0, 3.0));
    let _ = render(&mut app);
    let selected_out = render(&mut app);
    let return_with_sel = text_rect(&selected_out, "回到最新");
    assert!(
        (return_with_sel.center().x - return_rect.center().x).abs() < 1.5,
        "selection shifted live-follow button: before={return_rect:?} after={return_with_sel:?}"
    );
}

#[test]
fn shared_analyzer_keeps_remote_pane_lazy_until_remote_tab_is_opened() {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    let mut frame = eframe::Frame::_new_kittest();

    assert!(
        app.remote_pane.is_none(),
        "remote_pane must stay None at startup to avoid allocating a second Analyzer"
    );

    // Running frames on local workspace must keep remote_pane None.
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 680.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(
        app.remote_pane.is_none(),
        "local workspace frames must not allocate remote_pane"
    );

    // Switching to 远端 initializes remote_pane on demand without auto-connecting an unconfigured host.
    app.local.remote.open = true;
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 680.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(app.remote_pane.is_some());
    assert!(!app.local.remote.is_connecting());
    assert!(!app.local.remote.has_pending());
}

#[test]
fn live_horizon_hairline_has_zero_jitter_and_preserves_zoom_anchor() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let raw = source::sample().raw(0).unwrap();
    for ppp in [1.0_f32, 2.0_f32] {
        let ctx = egui::Context::default();
        ctx.set_pixels_per_point(ppp);
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                Observation {
                    timestamp_ticks: Some(0),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw.clone(),
                },
                Observation {
                    timestamp_ticks: Some(8_000),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw.clone(),
                },
            ])
            .unwrap();
        app.load(session, "live".into());
        app.follow_live = true;

        // Warm up one frame so screen_rect and ppp settle before sampling x.
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(783.0, 560.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            },
        );
        let mut observed_x = Vec::new();
        for horizon in [8.0_f64, 8.42, 8.420_001, 8.75, 9.123_456] {
            app.view = navigation::latest(horizon, 10.0, LIVE_TAIL_FRACTION);
            app.live_frame = Some(LiveFrame {
                end: Some(8.0),
                horizon: Some(horizon),
                detail_span: 10.0,
                overview_span: 20.0,
                overview: navigation::latest(horizon, 20.0, LIVE_TAIL_FRACTION),
            });
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(783.0, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            );
            let x = out
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::LineSegment { points, stroke }
                        if stroke.color == TEAL && points[0].x == points[1].x =>
                    {
                        Some(points[0].x)
                    }
                    _ => None,
                })
                .expect("visible teal hairline during live follow");
            observed_x.push(x);
        }
        assert!(
            observed_x.windows(2).all(|w| w[0] == w[1]),
            "teal hairline drifted across coasting horizon frames at ppp={ppp}: {observed_x:?}"
        );

        let before_horizon = app.live_horizon_endpoint().unwrap();
        assert!((before_horizon - 9.123_456).abs() < 1e-9);
        app.set_view_span(5.0, ZoomAnchor::CenterOrLive);
        let expected_view = navigation::latest(before_horizon, 5.0, LIVE_TAIL_FRACTION);
        assert!(
            (app.view.0 - expected_view.0).abs() < 1e-9
                && (app.view.1 - expected_view.1).abs() < 1e-9,
            "zooming while live-following must stay anchored to horizon, not jump back to data_end"
        );
    }
}

#[test]
fn embedded_inspector_stays_open_on_outside_clicks_and_closes_on_escape() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    app.load(source::sample(), "sample".into());
    app.initial_placement_pending = false;
    app.inspector_embedded = true;
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    assert!(app.drawer_open && app.use_embedded_inspector());

    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let _ = render(&mut app, vec![]);
    // The leading document icon is now an action. Exercise blank toolbar space here.
    let outside = egui::pos2(332.0, 18.0);
    let _ = render(
        &mut app,
        timeline_pointer(outside, egui::PointerButton::Primary, true),
    );
    let _ = render(
        &mut app,
        timeline_pointer(outside, egui::PointerButton::Primary, false),
    );
    assert!(
        app.drawer_open,
        "embedded bottom inspector must NOT dismiss on outside header/workspace clicks"
    );

    let _ = render(
        &mut app,
        vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
    );
    assert!(
        !app.drawer_open,
        "Escape must close the embedded bottom inspector"
    );
}


#[test]
fn document_menu_owns_first_escape_without_losing_the_inspector() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.load_file(source::sample(), PathBuf::from("sample.pcapng"));
    app.initial_placement_pending = false;
    app.inspector_embedded = true;
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let menu = |output: &egui::FullOutput| {
        output.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "打开抓包文件…")
        })
    };
    let escape = || vec![egui::Event::Key {
        key: egui::Key::Escape, physical_key: None, pressed: true,
        repeat: false, modifiers: egui::Modifiers::NONE,
    }];
    let _ = render(&mut app, vec![]);
    let icon = egui::pos2(20.0,18.0);
    for press in [true,false] {
        let _ = render(&mut app, timeline_pointer(icon, egui::PointerButton::Primary, press));
    }
    assert!(menu(&render(&mut app,vec![])));
    let _ = render(&mut app, escape());
    assert!(!menu(&render(&mut app,vec![])));
    assert!(app.drawer_open && app.selected == Some(0));
    let _ = render(&mut app, escape());
    assert!(!app.drawer_open);
}

#[test]
fn escape_clears_selection_when_inspector_is_closed() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    app.load(source::sample(), "sample".into());
    app.initial_placement_pending = false;
    app.drawer_open = false;
    app.selection = Some((2.0, 5.0));
    app.focused_selection = Some((2.0, 5.0));
    app.rebuild_filter();
    let selected_count = app.filtered_len();
    assert!(selected_count < app.session.packets.len());

    let mut frame = eframe::Frame::_new_kittest();
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 620.0))),
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(
        app.selection.is_none(),
        "Escape clears active time selection"
    );
    assert!(app.focused_selection.is_none());
    assert!(app.filtered_len() > selected_count);
}

#[test]
fn pcapng_section_switch_resets_inspector_scope_and_interaction_state() {
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    let raw = source::sample().raw(0).unwrap();
    let capture = Capture::from_observations(
        vec![
            Observation {
                timestamp_ticks: Some(1_000),
                ticks_per_second: Some(1_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: raw.len() as u32,
                data: raw.clone(),
            },
            Observation {
                timestamp_ticks: Some(2_000),
                ticks_per_second: Some(1_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 1,
                linktype: 1,
                original_len: raw.len() as u32,
                data: raw,
            },
        ],
        SourceMetadata {
            backend: "pcapng".into(),
            interface: None,
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .unwrap();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.load(source::from_capture(capture), "multi-section".into());
    assert_eq!(app.session.sections, vec![0, 1]);
    let custom_id = app.add_custom_track("自定义".into(), PacketFilterSet::default());
    app.track_scope = TrackScope::Custom(custom_id);
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    app.focused_selection = Some((0.0, 1.0));
    app.pan_origin = Some(DetailPan {
        owner: egui::Id::new("pan-test"),
        start_x: 10.0,
        view: (0.0, 1.0),
        moved: false,
    });
    app.overview_drag = Some(OverviewDrag {
        part: OverviewPart::Frame,
        x: 10.0,
        context: (0.0, 1.0),
        view: (0.0, 1.0),
    });
    app.track_drag_start = Some(0.2);
    app.track_drag_projection = Some((0.0, 1.0));

    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline_controls(ui));
            },
        )
    };
    let text_center = |out: &egui::FullOutput, wanted: &str| {
        out.shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {wanted:?}"))
    };
    let out = render(&mut app, vec![]);
    let combo = text_center(&out, "段 0");
    let _ = render(
        &mut app,
        timeline_pointer(combo, egui::PointerButton::Primary, true),
    );
    let _ = render(
        &mut app,
        timeline_pointer(combo, egui::PointerButton::Primary, false),
    );
    let out = render(&mut app, vec![]);
    let sec1 = text_center(&out, "段 1");
    let _ = render(
        &mut app,
        timeline_pointer(sec1, egui::PointerButton::Primary, true),
    );
    let _ = render(
        &mut app,
        timeline_pointer(sec1, egui::PointerButton::Primary, false),
    );

    assert_eq!(app.session.active_section, 1);
    assert!(app.detail_snapshot.is_none());
    assert!(!app.drawer_open);
    assert!(app.track_scope == TrackScope::Overall);
    assert!(app.focused_selection.is_none());
    assert!(app.pan_origin.is_none());
    assert!(app.overview_drag.is_none());
    assert!(app.track_drag_start.is_none());
    assert!(app.track_drag_projection.is_none());
}

#[test]
fn custom_track_direct_visual_reedit_and_compact_auto_naming() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.load(source::sample(), "sample".into());
    app.initial_placement_pending = false;

    let proto = |name: &str| {
        PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(name.into()),
        }]])
        .unwrap()
    };

    // Pin TCP track from Overall -> gets compact label and auto_named = true.
    app.apply_packet_filters(proto("TCP"));
    let (tcp_name, existed, _) = app.pin_applied_filter().expect("pin TCP");
    assert!(!existed);
    assert_eq!(
        tcp_name,
        packet_filter_ui::compact_filter_label(&proto("TCP"))
    );
    let tcp_id = app.custom_tracks[0].id;
    assert!(app.custom_track(tcp_id).unwrap().custom_name.is_none());

    // Pin a second track (UDP) smoothly without snowballing names.
    app.apply_packet_filters(proto("UDP"));
    let (udp_name, existed, _) = app.pin_applied_filter().expect("pin UDP");
    assert!(!existed);
    assert_eq!(
        udp_name,
        packet_filter_ui::compact_filter_label(&proto("UDP"))
    );
    assert_eq!(app.custom_tracks.len(), 2);

    // Click Track 1 (TCP): clears temporary filter, enters direct visual re-edit mode.
    app.apply_packet_filters(PacketFilterSet::default());
    app.choose_custom_track(tcp_id);
    assert!(app.packet_filters.is_empty());
    app.filter_panel_open = true;
    let mut frame = eframe::Frame::_new_kittest();
    let out = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    // Protocol legend and packet list can also show TCP. Target the editable
    // control aligned with the track caption, not an icon inside its label.
    let bar = visible_text(&out, |label| label == "轨道").expect("track criteria bar");
    let chip = out.shapes.iter().find_map(|s| match &s.shape {
        egui::Shape::Text(t) if t.galley.text() == "TCP" => {
            let rect = t.galley.rect.translate(t.pos.to_vec2());
            ((rect.center().y - bar.center().y).abs() <= 2. && rect.left() >= bar.right()).then_some(rect)
        }
        _ => None,
    })
        .expect("a sole remaining criterion opens the editor instead of removing the entire scope");
    let pos = chip.center();
    let mouse = |pressed| egui::Event::PointerButton {
        pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE,
    };
    let mut draw = |events| ctx.run(egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
        events, ..Default::default()
    }, |ctx| eframe::App::update(&mut app, ctx, &mut frame));
    draw(vec![egui::Event::PointerMoved(pos), mouse(true)]);
    draw(vec![mouse(false)]);
    let editor = draw(Vec::new());
    assert!(visible_text(&editor, |s| s == "应用").is_some());
    assert_eq!(app.custom_track(tcp_id).unwrap().filter, proto("TCP"));

    // Updating the filter on an auto-named track refreshes its compact label automatically.
    let tcp_or_udp = PacketFilterSet::from_rows(vec![
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("TCP".into()),
        }],
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("UDP".into()),
        }],
    ])
    .unwrap();
    let current_name = app.custom_track(tcp_id).unwrap().display_name();
    app.update_custom_track(tcp_id, current_name, tcp_or_udp.clone());
    assert_eq!(
        app.custom_track(tcp_id).unwrap().display_name(),
        packet_filter_ui::compact_filter_label(&tcp_or_udp)
    );
    assert!(app.custom_track(tcp_id).unwrap().custom_name.is_none());

    // Manually renaming locks the user's custom name.
    app.update_custom_track(tcp_id, "我的重要轨道".into(), tcp_or_udp);
    assert!(app.custom_track(tcp_id).unwrap().custom_name.is_some());
    app.update_custom_track(tcp_id, "我的重要轨道".into(), proto("ICMP"));
    assert_eq!(
        app.custom_track(tcp_id).unwrap().display_name(),
        "我的重要轨道"
    );
}

fn complete_report_jobs(
    app: &mut Analyzer,
    ctx: &egui::Context,
    active_remote: bool,
    remaining: usize,
) -> egui::FullOutput {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let output = ctx.run(Default::default(), |ctx| {
            app.poll_analysis_report(ctx, active_remote)
        });
        if app.analysis_report_jobs.len() == remaining {
            return output;
        }
        assert!(Instant::now() < deadline, "analysis report did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn late_report_copy_requires_its_workspace_generation_and_latest_sequence() {
    let mut app = test_app();
    app.load(source::sample(), String::new());
    let ctx = timeline_test_context();
    let start_copy = |app: &mut Analyzer| {
        let (release, gate) = std::sync::mpsc::channel();
        app.report_worker_gate = Some(gate);
        app.handle_analysis_report_action(&ctx, inspector_ui::ReportAction::CopyReportMarkdown);
        release
    };
    let older = start_copy(&mut app);
    app.selection = Some(app.view);
    app.rebuild_filter();
    let newest = start_copy(&mut app);
    assert_eq!(app.analysis_report_jobs.len(), 2);
    newest.send(()).unwrap();
    let expected = app.analysis_report_markdown().unwrap();
    let new = complete_report_jobs(&mut app, &ctx, false, 1);
    assert!(new.platform_output.commands.iter().any(|command| {
        matches!(command, egui::OutputCommand::CopyText(text) if text == &expected)
    }));
    older.send(()).unwrap();
    let old = complete_report_jobs(&mut app, &ctx, false, 0);
    assert!(old.platform_output.commands.is_empty());

    let other_workspace = start_copy(&mut app);
    other_workspace.send(()).unwrap();
    assert!(complete_report_jobs(&mut app, &ctx, true, 0)
        .platform_output
        .commands
        .is_empty());

    let old_session = start_copy(&mut app);
    app.load(source::sample(), String::new());
    old_session.send(()).unwrap();
    assert!(complete_report_jobs(&mut app, &ctx, false, 0)
        .platform_output
        .commands
        .is_empty());
}

#[test]
fn resident_all_packets_uses_implicit_arrival_order_for_rows_keys_and_scroll() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "arrival order test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            (0..64)
                .map(|index| {
                    let data = synth_eth_ipv4_udp(50000, 88, &[]);
                    Observation {
                        timestamp_ticks: (index != 63).then_some(64 - index),
                        ticks_per_second: Some(1),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data,
                    }
                })
                .collect(),
        )
        .unwrap();

    let mut app = test_app();
    app.load(session, String::new());
    let ctx = timeline_test_context();
    app.switch_to_packets(&ctx);
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new(("show-all-packets", app.session_generation)),
            true,
        )
    });
    test_protocol_filter(&mut app, FilterPredicate::Protocol("TCP".into()));
    app.rebuild_filter();
    assert_eq!(app.filtered_len(), 0);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 280.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.show_main_workspace(ui, false));
                app.handle_workspace_keyboard(ctx);
            },
        )
    };
    let key = |key| {
        vec![egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]
    };
    let initial = render(&mut app, vec![]);
    let newest = visible_text(&initial, |text| text == "#64").unwrap();
    let next = visible_text(&initial, |text| text == "#63").unwrap();
    assert!(newest.top() < next.top());
    assert!(app.all_packet_section_index(&ctx).is_none());

    assert!(app.selected.is_none());
    render(&mut app, key(egui::Key::ArrowDown));
    assert_eq!(app.selected, Some(63));
    render(&mut app, key(egui::Key::ArrowDown));
    assert_eq!(app.selected, Some(62));
    render(&mut app, key(egui::Key::ArrowUp));
    assert_eq!(app.selected, Some(63));
    render(&mut app, key(egui::Key::Enter));
    assert_eq!(app.selected, Some(63));
    assert!(app.drawer_open);

    for pressed in [true, false] {
        render(
            &mut app,
            timeline_pointer(newest.center(), egui::PointerButton::Primary, pressed),
        );
    }
    assert!(
        ctx.wants_keyboard_input(),
        "clicked arrival row holds focus"
    );
    render(&mut app, key(egui::Key::ArrowDown));
    assert_eq!(app.selected, Some(62));

    app.selected = Some(0);
    app.pending_scroll_to_selected = Some(0);
    let scrolled = render(&mut app, vec![]);
    assert!(visible_text(&scrolled, |text| text == "#1").is_some());
    assert!(visible_text(&scrolled, |text| text == "#64").is_none());
    assert!(app.pending_scroll_to_selected.is_none());
}

#[test]
fn diagnostics_report_header_copies_and_exports_the_same_absolute_frame_scope() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "report test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            (0..4_099)
                .map(|id| {
                    let data = synth_eth_ipv4_tcp(
                        50500,
                        443,
                        if id == 0 { 0x04 } else { 0x10 },
                        4096,
                        &[],
                    );
                    Observation {
                        timestamp_ticks: Some(id),
                        ticks_per_second: Some(10_000),
                        timestamp_offset_seconds: Some(1_700_000_000),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data,
                    }
                })
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.load_source(
        session,
        String::new(),
        ViewedSource::Remote("测试网卡".into()),
    );
    app.remote_base_offset = 195_000;
    app.remote_hydration.body_omitted = vec![false, true];
    app.selection = Some((0.0, 0.4098));
    app.rebuild_filter();
    let expected = app.analysis_report_markdown().unwrap();
    for text in [
        r"报文 \#195001",
        "已检查 4095 / 4098 帧",
        "缺少原始数据 1 帧",
        "预算跳过 2 帧",
    ] {
        assert!(expected.contains(text), "missing {text}");
    }
    let directory = std::env::temp_dir().join(format!("pa-report-header-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let dest = directory.join("report.md");
    app.report_export_intercept = Some(dest.clone());
    let ctx = timeline_test_context();
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.poll_analysis_report(ctx, false);
                egui::CentralPanel::default()
                    .show(ctx, |ui| app.diagnostics_view(ui))
                    .inner
            },
        )
    };
    let center = |output: &egui::FullOutput, label: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(Rect::from_min_size(text.pos, text.galley.size()).center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no rendered label {label}"))
    };
    let click = |app: &mut Analyzer, pos| {
        let event = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(app, vec![egui::Event::PointerMoved(pos), event(true)]);
        render(app, vec![event(false)])
    };
    let (release_copy, gate) = std::sync::mpsc::channel();
    app.report_worker_gate = Some(gate);
    let initial = render(&mut app, vec![]);
    center(&initial, "双向连接");
    let copy_clicked = click(&mut app, center(&initial, "复制分析摘要"));
    assert!(copy_clicked.platform_output.commands.is_empty());
    assert!(!app.analysis_report_jobs.is_empty());
    center(&render(&mut app, vec![]), "双向连接");
    release_copy.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let copied = loop {
        let result = render(&mut app, vec![]);
        if app.analysis_report_jobs.is_empty() {
            break result;
        }
        assert!(Instant::now() < deadline, "clipboard report did not finish");
        std::thread::yield_now();
    };
    assert!(copied.platform_output.commands.iter().any(|command| {
        matches!(command, egui::OutputCommand::CopyText(text) if text == &expected)
    }));

    let (release_export, gate) = std::sync::mpsc::channel();
    app.report_worker_gate = Some(gate);
    click(&mut app, center(&initial, "⋯"));
    let overflow = render(&mut app, vec![]);
    click(&mut app, center(&overflow, "导出 Markdown…"));
    assert!(!app.analysis_report_jobs.is_empty());
    assert!(!dest.exists());
    app.load(source::sample(), String::new());
    render(&mut app, vec![]);
    release_export.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !app.analysis_report_jobs.is_empty() {
        render(&mut app, vec![]);
        assert!(Instant::now() < deadline, "export report did not finish");
        std::thread::yield_now();
    }
    assert_eq!(std::fs::read(&dest).unwrap(), expected.as_bytes());
    std::fs::remove_file(dest).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn workbench_palette_gates_selection_export_on_a_time_range_without_frames() {
    let mut app = test_app();
    app.load_source(
        Analyzer::new_dormant().session,
        String::new(),
        ViewedSource::Example("空会话"),
    );
    app.command_palette.open = true;
    app.command_palette.query = "导出".into();
    let ctx = timeline_test_context();
    let mut frame = eframe::Frame::_new_kittest();
    let mut show = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1100.0, 720.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let shows = |output: egui::FullOutput, label: &str| {
        output.shapes.iter().any(|shape| {
            matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == label)
        })
    };
    let export = "导出选区 / 筛选报文…";
    app.selection = None;
    let _ = show(&mut app);
    assert!(!shows(show(&mut app), export));
    app.selection = Some((1.0, 1.0));
    assert!(!shows(show(&mut app), export));
    app.selection = Some((1.0, 2.0));
    let output = show(&mut app);
    assert!(shows(output.clone(), export));
    assert!(!shows(output, "导出分析报告（Markdown）…"));
}

#[test]
fn markdown_report_atomic_export_writes_clean_file_and_leaves_no_temp_files() {
    let app = test_app();
    let ids: Vec<usize> = (0..app.session.packets.len()).collect();
    let report =
        inspector_ui::build_markdown_report("演示数据", &app.session, &ids, &app.remote_hydration);
    assert!(report.contains("# 网络抓包分析报告"));
    assert!(report.contains("## 2. 协议层次分布"));

    let dir = std::env::temp_dir().join(format!(
        "protocol-analyzer-md-report-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("analysis-report.md");
    write_file_atomically(&dest, report.as_bytes()).unwrap();
    let written = std::fs::read_to_string(&dest).unwrap();
    assert_eq!(written, report);
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["analysis-report.md"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_saved_rule_migrates_to_auto_named_and_updates_when_cleared() {
    let mut app = test_app();
    let ip_pair = PacketFilterSet::from_rows(vec![vec![
        FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Address {
                direction: source::AddressDirection::Source,
                matcher: source::AddressMatcher::Exact(source::Address::Ip(
                    "192.168.31.163".parse().unwrap(),
                )),
            },
        },
        FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Address {
                direction: source::AddressDirection::Destination,
                matcher: source::AddressMatcher::Exact(source::Address::Ip(
                    "220.196.12.75".parse().unwrap(),
                )),
            },
        },
    ]])
    .unwrap();
    let tcp = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    }]])
    .unwrap();

    let legacy_rules = vec![
        workbench_preferences::SavedRule {
            name: "源地址 等于 192.168.31.163 且 目的地址 等于 220.196.12.75".into(),
            filter: ip_pair.clone(),
            visible: true,
            pin_to_status_bar: true,
            scope: workbench_preferences::RuleScope::Portable,
            auto_named: None,
        },
        workbench_preferences::SavedRule {
            name: "生产核心流量".into(),
            filter: tcp.clone(),
            visible: true,
            pin_to_status_bar: true,
            scope: workbench_preferences::RuleScope::Portable,
            auto_named: None,
        },
    ];
    app.load_saved_rules(&legacy_rules);
    assert_eq!(app.custom_tracks.len(), 2);

    let migrated_id = app.custom_tracks[0].id;
    assert!(app.custom_track(migrated_id).unwrap().custom_name.is_none());
    assert_eq!(
        app.custom_track(migrated_id).unwrap().display_name(),
        packet_filter_ui::compact_filter_label(&ip_pair)
    );

    let manual_id = app.custom_tracks[1].id;
    assert_eq!(
        app.custom_track(manual_id).unwrap().custom_name.as_deref(),
        Some("生产核心流量")
    );
    assert_eq!(
        app.custom_track(manual_id).unwrap().display_name(),
        "生产核心流量"
    );

    // Persistence writes explicit auto_named flags back out.
    let mut persisted = workbench_preferences::WorkbenchPreferences::default();
    app.merge_portable_preferences(&mut persisted);
    assert_eq!(persisted.rules.len(), 2);
    assert_eq!(persisted.rules[0].auto_named, Some(true));
    assert_eq!(persisted.rules[0].name, "");
    assert_eq!(persisted.rules[1].auto_named, Some(false));
    assert_eq!(persisted.rules[1].name, "生产核心流量");

    // Clearing all conditions on the migrated track updates its name live instead of keeping stale IP prose.
    let current_name = app.custom_track(migrated_id).unwrap().display_name();
    app.update_custom_track(migrated_id, current_name, PacketFilterSet::default());
    assert!(app.custom_track(migrated_id).unwrap().custom_name.is_none());
    assert_eq!(
        app.custom_track(migrated_id).unwrap().display_name(),
        "未筛选轨道"
    );
}

#[test]
fn clearing_custom_track_name_restores_auto_naming_and_live_tracks_edits() {
    let mut app = test_app();
    let proto = |name: &str| {
        PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(name.into()),
        }]])
        .unwrap()
    };

    // Unnamed blank custom track starts auto_named and live-tracks filter edits.
    let blank_id = app.add_custom_track(String::new(), PacketFilterSet::default());
    assert!(app.custom_track(blank_id).unwrap().custom_name.is_none());
    assert_eq!(
        app.custom_track(blank_id).unwrap().display_name(),
        "未筛选轨道"
    );
    let blank_name = app.custom_track(blank_id).unwrap().display_name();
    app.update_custom_track(blank_id, blank_name, proto("TCP"));
    assert_eq!(app.custom_track(blank_id).unwrap().display_name(), "TCP");
    assert!(app.custom_track(blank_id).unwrap().custom_name.is_none());

    // Manually renaming locks the name.
    app.rename_custom_track(blank_id, "我的关注轨");
    assert_eq!(
        app.custom_track(blank_id).unwrap().custom_name.as_deref(),
        Some("我的关注轨")
    );
    assert_eq!(
        app.custom_track(blank_id).unwrap().display_name(),
        "我的关注轨"
    );
    app.update_custom_track(blank_id, "我的关注轨".into(), proto("UDP"));
    assert_eq!(
        app.custom_track(blank_id).unwrap().display_name(),
        "我的关注轨"
    );

    // Clearing the custom name to whitespace restores auto-naming and recomputes immediately.
    app.rename_custom_track(blank_id, "   ");
    assert!(app.custom_track(blank_id).unwrap().custom_name.is_none());
    assert_eq!(app.custom_track(blank_id).unwrap().display_name(), "UDP");

    // Subsequent filter edits (including clearing to empty) update live again.
    app.update_custom_track(blank_id, "UDP".into(), proto("ICMP"));
    assert_eq!(app.custom_track(blank_id).unwrap().display_name(), "ICMP");
    app.update_custom_track(blank_id, "ICMP".into(), PacketFilterSet::default());
    assert_eq!(
        app.custom_track(blank_id).unwrap().display_name(),
        "未筛选轨道"
    );
}

#[test]
fn duration_parser_and_map_zoom_log_scale_anchor_live_80_percent() {
    assert!((parse_duration_seconds("500ms").unwrap() - 0.5).abs() < 1e-9);
    assert!((parse_duration_seconds("500 毫秒").unwrap() - 0.5).abs() < 1e-9);
    assert!((parse_duration_seconds("250us").unwrap() - 0.00025).abs() < 1e-12);
    assert!((parse_duration_seconds("15s").unwrap() - 15.0).abs() < 1e-9);
    assert!((parse_duration_seconds("15").unwrap() - 15.0).abs() < 1e-9);
    assert!((parse_duration_seconds("2m").unwrap() - 120.0).abs() < 1e-9);
    assert!((parse_duration_seconds("1.5分").unwrap() - 90.0).abs() < 1e-9);
    assert!((parse_duration_seconds("1h").unwrap() - 3600.0).abs() < 1e-9);
    assert!((parse_duration_seconds("2小时").unwrap() - 7200.0).abs() < 1e-9);
    assert_eq!(parse_duration_seconds(""), None);
    assert_eq!(parse_duration_seconds("0s"), None);
    assert_eq!(parse_duration_seconds("-5s"), None);
    assert_eq!(parse_duration_seconds("abc"), None);
    assert_eq!(parse_duration_seconds("10days"), None);
    assert_eq!(format_duration(3600.0), "1.0 小时");

    // Logarithmic zoom mapping round-trips cleanly between max_span (0.0) and MIN_SPAN (1.0).
    let max_span = 300.0;
    assert_eq!(
        span_to_zoom_t(max_span, navigation::MIN_SPAN, max_span),
        0.0
    );
    assert_eq!(
        span_to_zoom_t(navigation::MIN_SPAN, navigation::MIN_SPAN, max_span),
        1.0
    );
    for t in [0.0, 0.25, 0.5, 0.75, 1.0] {
        let span = zoom_t_to_span(t, navigation::MIN_SPAN, max_span);
        let roundtrip = span_to_zoom_t(span, navigation::MIN_SPAN, max_span);
        assert!((roundtrip - t).abs() < 1e-9, "t={t}, roundtrip={roundtrip}");
    }

    // set_view_span while live-following keeps follow_live=true and pins horizon at 80%.
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "zoom-live".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let raw = source::sample().raw(0).unwrap();
    let obs = |seconds: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(seconds),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: raw.len() as u32,
        data: raw.clone(),
    };
    session.append_live(vec![obs(1), obs(41)]).unwrap();
    app.load(session, String::new());
    app.follow_latest();
    let horizon = app.live_horizon_endpoint().unwrap();
    app.set_view_span(10.0, ZoomAnchor::CenterOrLive);
    assert!(app.follow_live);
    assert!(((app.view.1 - app.view.0) - 10.0).abs() < 1e-9);
    assert!((((horizon - app.view.0) / 10.0) - (1.0 - LIVE_TAIL_FRACTION)).abs() < 1e-9);

    // CursorFraction zoom exits live-follow cleanly without rightward snap.
    let before = app.view;
    let anchor_x = before.0 + 0.5 * (before.1 - before.0);
    app.set_view_span(5.0, ZoomAnchor::CursorFraction(0.5));
    assert!(!app.follow_live);
    assert!(((app.view.1 - app.view.0) - 5.0).abs() < 1e-9);
    let after_center = (app.view.0 + app.view.1) * 0.5;
    assert!((after_center - anchor_x).abs() < 1e-9);
}

#[test]
fn exiting_live_follow_has_zero_horizontal_jump_across_overview_pan_and_zoom() {
    let raw = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "zero-jump".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let obs = |seconds: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(seconds),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: raw.len() as u32,
        data: raw.clone(),
    };
    session.append_live(vec![obs(1), obs(41)]).unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.follow_latest();
    let live_view = app.view;
    let live_overview = app.overview_range();
    assert!(live_view.1 > 40.0, "live view must carry 20% headroom");

    // 1. Exiting live-follow must NOT snap overview_range backward.
    app.follow_live = false;
    assert_eq!(app.overview_range(), live_overview);

    // 2. Zero-delta drag press-and-hold during live-follow does not snap back.
    app.follow_latest();
    let owner = egui::Id::new("zero-jump-drag");
    assert!(!app.apply_detail_gesture(DetailGesture::Drag {
        owner,
        start_x: Some(100.0),
        x: Some(100.0),
        width: 400.0,
        released: false,
    }));
    assert!(app.follow_live);
    // Simulate live view advancing while button is held stationary.
    app.view = (app.view.0 + 1.5, app.view.1 + 1.5);
    let advanced = app.view;
    assert!(!app.apply_detail_gesture(DetailGesture::Drag {
        owner,
        start_x: None,
        x: Some(100.0),
        width: 400.0,
        released: true,
    }));
    assert_eq!(app.view, advanced);
    assert!(app.follow_live);

    // 3. Wheel zoom out of live-follow keeps anchor stationary without 20% rightward snap.
    app.follow_latest();
    let before_zoom = app.view;
    let anchor_t = before_zoom.0 + 0.5 * (before_zoom.1 - before_zoom.0);
    assert!(app.apply_detail_gesture(DetailGesture::Zoom {
        fraction: 0.5,
        factor: 0.5,
    }));
    assert!(!app.follow_live);
    let zoomed_center = (app.view.0 + app.view.1) * 0.5;
    assert!((zoomed_center - anchor_t).abs() < 1e-9);
    assert!(((app.view.1 - app.view.0) - (before_zoom.1 - before_zoom.0) * 0.5).abs() < 1e-9);

    // 4. Small leftward pan out of live-follow shifts by exact delta without removing headroom.
    app.follow_latest();
    let before_pan = app.view;
    let span = before_pan.1 - before_pan.0;
    assert!(app.apply_detail_gesture(DetailGesture::Pan { fraction: -0.05 }));
    assert!(!app.follow_live);
    assert!((app.view.0 - (before_pan.0 - 0.05 * span)).abs() < 1e-9);
    assert!((app.view.1 - (before_pan.1 - 0.05 * span)).abs() < 1e-9);
}

#[test]
fn detached_live_pan_advances_on_every_frame_across_packet_bursts() {
    let mut app = test_app();
    app.remote_appending = true;
    let start = Instant::now();
    let span = 2.0;
    app.begin_live_follow(span, 8.0);
    app.publish_live_frame_at(Some(40.0), true, start);
    let live_view = app.view;
    assert_eq!(app.overview_range(), navigation::latest(40.0, 8.0, LIVE_TAIL_FRACTION));
    assert!(!app.apply_detail_gesture(DetailGesture::Pan { fraction: 0.0 }));
    assert_eq!(app.view, live_view);

    assert!(app.apply_detail_gesture(DetailGesture::Pan { fraction: -0.4 }));
    assert!(!app.follow_live);
    assert!(app.live_frame.is_none());
    assert!((app.view.1 - (live_view.1 - 0.8)).abs() < 1e-9);
    let mut crossed_data_end = false;
    for frame in 1..=60 {
        let data_end = 40.0 + f64::from(frame / 8) * 0.145;
        let before = app.view;
        assert!(app.apply_detail_gesture_in(DetailGesture::Pan { fraction: 0.025 }, 0.0, data_end));
        if app.follow_live {
            assert!(((app.view.1 - app.view.0) - span).abs() < 1e-9);
            crossed_data_end = true;
            break;
        }
        let limit = data_end + span * LIVE_TAIL_FRACTION;
        assert!((app.view.1 - (before.1 + 0.05).min(limit)).abs() < 1e-9);
        assert!(((app.view.1 - app.view.0) - span).abs() < 1e-9);
        crossed_data_end |= before.1 < data_end && app.view.1 > data_end;
    }
    assert!(crossed_data_end);
}

#[test]
fn offline_pan_stops_at_the_last_packet() {
    let mut app = test_app();
    app.follow_live = false;
    app.view = (4.0, 6.0);
    let pan = DetailGesture::Pan { fraction: 0.25 };
    for end in [6.5, 7.0, 7.5, 8.0] {
        assert!(app.apply_detail_gesture_in(pan, 0.0, 8.0));
        assert_eq!(app.view, (end - 2.0, end));
    }
    assert!(!app.apply_detail_gesture_in(pan, 0.0, 8.0));
    assert_eq!(app.view, (6.0, 8.0));
}

#[test]
fn timeline_navigation_coalesces_packet_results_until_the_last_gesture_settles() {
    let ctx = egui::Context::default();
    let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
    app.initial_placement_pending = false;
    app.selection = None;
    app.view = (0.0, app.navigation_end() * 0.5);
    app.rebuild_filter();
    let original = app.packet_list_request.as_ref().unwrap().range.0;
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, time, pan| {
        let _ = ctx.run(
            egui::RawInput {
                time: Some(time),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(960.0, 680.0))),
                ..Default::default()
            },
            |ctx| {
                if pan {
                    assert!(app.apply_detail_gesture(DetailGesture::Pan { fraction: 0.2 }));
                    app.note_timeline_navigation(ctx);
                }
                eframe::App::update(app, ctx, &mut frame);
            },
        );
        app.packet_list_request.as_ref().unwrap().range.0
    };

    assert_eq!(render(&mut app, 0.01, true), original);
    assert_eq!(render(&mut app, 0.08, true), original);
    assert_eq!(render(&mut app, 0.16, false), original);
    let settled = render(&mut app, 0.19, false);
    assert!(settled > original);
    assert_eq!(settled, app.view.0);
}

#[test]
fn embedded_splitter_is_keyboard_adjustable_and_resets_on_both_axes() {
    for (width, id, grow) in [
        (920.0, "embedded-packet-details", egui::Key::ArrowUp),
        (1280.0, "embedded-packet-details-side", egui::Key::ArrowLeft),
    ] {
        let ctx = timeline_test_context();
        let mut app = test_app();
        app.inspector_embedded = true;
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        let render = |app: &mut Analyzer, events, modifiers| {
            let mut rect = None;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 720.0))),
                    modifiers,
                    events,
                    ..Default::default()
                },
                |ctx| rect = app.show_embedded_inspector(ctx),
            );
            rect.unwrap()
        };
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        let none = egui::Modifiers::NONE;
        let extent = |rect: Rect| {
            if width < 960.0 {
                rect.height()
            } else {
                rect.width()
            }
        };
        let default = render(&mut app, vec![], none);
        // Focusing the registered splitter exercises the same egui focus path as Tab.
        let splitter = egui::Id::new(id).with("splitter");
        assert!(ctx.read_response(splitter).is_some());
        ctx.memory_mut(|m| m.request_focus(splitter));
        render(&mut app, vec![], none);
        let bigger = render(&mut app, vec![key(grow, none)], none);
        assert_eq!(extent(bigger), extent(default) + 8.0);
        let shift = egui::Modifiers::SHIFT;
        let bigger = render(&mut app, vec![key(grow, shift)], shift);
        assert_eq!(extent(bigger), extent(default) + 32.0);
        let reset = render(&mut app, vec![key(egui::Key::Home, none)], none);
        assert_eq!(extent(reset), extent(default));
    }
}

#[test]
fn embedded_inspector_animates_both_docks_and_retains_snapshot_through_close() {
    for width in [920.0, 1280.0] {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut app = test_app();
        app.inspector_embedded = true;
        let render = |app: &mut Analyzer, time| {
            let mut rect = None;
            let output = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 720.0))),
                    ..Default::default()
                },
                |ctx| rect = app.show_embedded_inspector(ctx),
            );
            let alpha = output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().starts_with("#1 · ") => text
                    .galley
                    .rows
                    .iter()
                    .flat_map(|row| &row.visuals.mesh.vertices)
                    .filter(|vertex| vertex.color != Color32::PLACEHOLDER)
                    .map(|vertex| vertex.color.a())
                    .max()
                    .or_else(|| Some(text.fallback_color.a())),
                _ => None,
            });
            (
                rect.map(|rect| {
                    if width >= 960.0 {
                        rect.width()
                    } else {
                        rect.height()
                    }
                }),
                alpha,
            )
        };

        assert_eq!(render(&mut app, 0.0).0, None);
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        assert_eq!(render(&mut app, 0.01).0, None);
        let (partial, alpha) = render(&mut app, 0.10);
        let partial = partial.unwrap();
        let (full, alpha_full) = render(&mut app, 0.22);
        let full = full.unwrap();
        assert_eq!(partial.fract(), 0.0);
        assert!((partial - (full * 0.875).round()).abs() <= 1.0);
        assert!(
            alpha.is_some_and(|alpha| alpha > 0 && alpha < 255),
            "{width}: {alpha:?}"
        );
        assert_eq!(alpha_full, Some(255));

        app.drawer_open = false;
        assert_eq!(render(&mut app, 0.30).0, Some(full));
        let (closing, alpha) = render(&mut app, 0.35);
        assert!(closing.is_some_and(|extent| extent >= 1.0 && extent < partial));
        assert!(
            alpha.is_some_and(|alpha| alpha > 0 && alpha < 255),
            "{width}: {alpha:?}"
        );
        assert_eq!(app.detail_snapshot.as_ref().unwrap().index, 0);
        assert_eq!(render(&mut app, 0.49).0, None);
        assert!(app.detail_snapshot.is_none());

        ctx.style_mut(|style| style.animation_time = 0.0);
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        assert_eq!(render(&mut app, 0.50).0, Some(full));
        app.drawer_open = false;
        assert_eq!(render(&mut app, 0.51).0, None);
        assert!(app.detail_snapshot.is_none());
    }
}

#[test]
fn pure_condition_track_migrates_filter_named_rules_even_with_false_flag() {
    let mut app = test_app();
    let tcp = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    }]])
    .unwrap();
    let udp = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("UDP".into()),
    }]])
    .unwrap();
    app.load_saved_rules(&[
        workbench_preferences::SavedRule {
            name: packet_filter_ui::compact_filter_label(&tcp),
            filter: tcp.clone(),
            visible: true,
            pin_to_status_bar: true,
            scope: workbench_preferences::RuleScope::Portable,
            auto_named: Some(false),
        },
        workbench_preferences::SavedRule {
            name: String::new(),
            filter: udp.clone(),
            visible: true,
            pin_to_status_bar: true,
            scope: workbench_preferences::RuleScope::Portable,
            auto_named: Some(true),
        },
    ]);
    assert_eq!(app.custom_tracks.len(), 2);
    assert!(app.custom_tracks[0].custom_name.is_none());
    assert_eq!(app.custom_tracks[0].display_name(), "TCP");
    assert!(app.custom_tracks[1].custom_name.is_none());
    assert_eq!(app.custom_tracks[1].display_name(), "UDP");

    // Editing filter directly updates display_name without stale divergence.
    let id = app.custom_tracks[0].id;
    app.update_custom_track(id, String::new(), udp);
    assert_eq!(app.custom_track(id).unwrap().display_name(), "UDP");
}

#[test]
fn inline_quick_search_and_inspector_actions_apply_filters() {
    // 1. Smart quick search parsing: protocol, :port, IP/CIDR, and keyword tokens.
    let parsed = parse_quick_search_filter("tcp :443 192.168.1.0/24 hello");
    let conds = parsed.conditions();
    assert_eq!(conds.len(), 4);
    assert!(conds
        .iter()
        .any(|c| matches!(&c.predicate, FilterPredicate::Protocol(p) if p == "TCP")));
    assert!(conds.iter().any(|c| matches!(
        &c.predicate,
        FilterPredicate::Port {
            direction: source::AddressDirection::Either,
            range
        } if *range == (443..=443)
    )));
    assert!(conds.iter().any(|c| matches!(
        &c.predicate,
        FilterPredicate::Address {
            direction: source::AddressDirection::Either,
            ..
        }
    )));
    assert!(conds
        .iter()
        .any(|c| matches!(&c.predicate, FilterPredicate::TextContains(t) if t == "hello")));

    // 2. Inspector FilterCondition and FilterFlow actions apply cleanly to Analyzer.
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.load(source::sample(), String::new());
    app.main_view = MainView::Topology;

    let proto_cond = FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("UDP".into()),
    };
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Vec<inspector_ui::InspectorUiAction>>(egui::Id::new(
            "inspector-ui-actions-queue",
        ))
        .push(inspector_ui::InspectorUiAction::FilterCondition(
            proto_cond.clone(),
        ));
    });
    app.drain_inspector_actions(&ctx);
    assert!(app.packet_filters.conditions().contains(&proto_cond));

    let flow_key = protocol_analyzer_core::TransportFlowKey {
        vlan: Some(Default::default()),
        section: 0,
        interface: 0,
        protocol: protocol_analyzer_core::TransportProtocol::Tcp,
        a: "192.0.2.1:50000".parse().unwrap(),
        b: "192.0.2.2:443".parse().unwrap(),
    };
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Vec<inspector_ui::InspectorUiAction>>(egui::Id::new(
            "inspector-ui-actions-queue",
        ))
        .push(inspector_ui::InspectorUiAction::FilterFlow(flow_key));
    });
    app.drain_inspector_actions(&ctx);
    assert_eq!(
        app.packet_filters,
        PacketFilterSet::for_transport_flow(flow_key)
    );
    assert!(workbench_integration::packets(&ctx, app.session_generation));

    let structured = app.packet_filters.clone();
    app.execute_palette_command(
        &ctx,
        command_palette::Command::QuickFilter("tcp :443".into()),
    );
    assert_eq!(app.packet_filters, structured);
    assert_eq!(app.packet_quick_search, "tcp :443");
}

#[cfg(target_os = "macos")]
mod paged_list {
    use super::*;
    use crate::local_viewport::{ActiveRecording, ActiveWindow};
    use protocol_analyzer_core::{
        Capture, FileCaptureStream, Knowledge, SourceMetadata, StopReason,
    };

    // Publish two real committed prefixes independently of polling the query worker.
    struct LivePage {
        app: Analyzer,
        ctx: egui::Context,
        recording: Arc<ActiveRecording>,
        next: ActiveWindow,
        _dir: TempDir,
    }

    impl LivePage {
        fn new(initial: usize, total: usize) -> Self {
            let dir = TempDir::new("pa-paged-list");
            let path = dir.0.join("live.pcapng");
            let metadata = SourceMetadata {
                backend: "paged list fixture".into(),
                interface: Some("test0".into()),
                clock: None,
            };
            Capture::from_observations(
                (1..=total as u64)
                    .map(capture_save_test_observation)
                    .collect(),
                metadata.clone(),
                StopReason::UserStopped,
                Knowledge::Unknown,
                Knowledge::Unknown,
            )
            .unwrap()
            .export_live_pcapng(&path)
            .unwrap();
            let mut stream = FileCaptureStream::new(std::fs::File::open(&path).unwrap()).unwrap();
            let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            let source = crate::remote::feed::SourceId {
                host: String::new(),
                profile: crate::local_viewport::PROFILE,
                profile_id: String::new(),
                generation: None,
                started_ns: None,
                session: "paged-list".into(),
                interface: "test0".into(),
            };
            let (recording, mut index) =
                ActiveRecording::prepare_for_test(&path, writer, source, metadata).unwrap();
            let mut batch = |start: usize, end: usize| {
                let frames: Vec<_> = (start..end)
                    .map(|_| stream.next_frame().unwrap().unwrap())
                    .collect();
                let tail = frames
                    .iter()
                    .enumerate()
                    .skip(
                        frames
                            .len()
                            .saturating_sub(crate::live_tail::IPC_TAIL_BATCH_LIMIT),
                    )
                    .map(|(i, f)| {
                        crate::live_tail::extract_live_tail_row(
                            (start + i + 1) as u64,
                            &f.observation,
                        )
                        .unwrap()
                    })
                    .collect();
                ActiveWindow::new(index.commit(frames).unwrap())
                    .unwrap()
                    .with_tail_rows(tail)
            };
            let mut app = test_app();
            app.active_paged_source = Some(recording.source.clone());
            app.publish_active_workbench(recording.clone(), batch(0, initial))
                .unwrap();
            app.remote_appending = true; // Enable the same capture controls without opening a device.
            let next = batch(initial, total);
            Self {
                app,
                ctx: timeline_test_context(),
                recording,
                next,
                _dir: dir,
            }
        }

        fn publish(&mut self) {
            self.app
                .publish_active_workbench(self.recording.clone(), self.next.clone())
                .unwrap();
        }

        fn settle(&mut self) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                self.app.sync_local_viewport(&self.ctx);
                let p = self.app.viewport_provider.as_ref().unwrap();
                assert!(p.error.is_none(), "{:?}", p.error);
                if p.idle() {
                    break;
                }
                assert!(Instant::now() < deadline, "active queries did not settle");
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        fn render(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
            self.ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 520.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| self.app.packet_list(ui));
                },
            )
        }

        fn click(&mut self, label: &str) -> egui::FullOutput {
            let pos = visible_text(&self.render(vec![]), |s| s == label)
                .unwrap()
                .center();
            self.render(vec![egui::Event::PointerMoved(pos)]);
            self.render(timeline_pointer(pos, egui::PointerButton::Primary, true));
            self.render(timeline_pointer(pos, egui::PointerButton::Primary, false))
        }
    }

    fn painted_ids(output: &egui::FullOutput) -> Vec<u64> {
        output
            .shapes
            .iter()
            .filter_map(|shape| {
                let egui::Shape::Text(t) = &shape.shape else {
                    return None;
                };
                if !shape.clip_rect.contains(t.visual_bounding_rect().center()) {
                    return None;
                }
                t.galley.text().strip_prefix('#')?.parse().ok()
            })
            .collect()
    }

    #[test]
    fn manual_pause_keeps_visible_page_and_return_to_latest_resumes_immediately() {
        let mut page = LivePage::new(3, 1005);
        page.settle();
        assert_eq!(painted_ids(&page.render(vec![])), [3, 2, 1]);
        page.click("暂停刷新");
        assert!(page.app.live_list_motion.manual_pause);
        page.publish();
        page.settle();
        let frozen = page.render(vec![]);
        assert_eq!(painted_ids(&frozen), [3, 2, 1]);
        assert!(visible_text(&frozen, |s| s == "已暂停刷新 · 新增 +1,002 条").is_some());
        let resumed = page.click("继续实时");
        assert!(painted_ids(&resumed).starts_with(&[1005, 1004, 1003]));
        assert!(!page.app.live_list_motion.manual_pause);
        assert!(!page.app.live_list_motion.is_detached());
        assert_eq!(page.app.live_list_motion.last_scroll_offset, 0.0);
        page.click("暂停刷新");
        page.click("继续实时");
        assert!(!page.app.live_list_motion.is_detached());
    }

    #[test]
    fn live_tail_precedes_sqlite_and_deduplicates_the_displayed_page() {
        let mut page = LivePage::new(3, 5);
        assert!(page.app.viewport_provider.as_ref().unwrap().rows.is_empty());
        assert_eq!(painted_ids(&page.render(vec![])), [3, 2, 1]);
        page.settle();
        page.publish();
        let p = page.app.viewport_provider.as_ref().unwrap();
        assert_eq!(p.rows.first().unwrap().packet_id, 3);
        assert_eq!(p.live_tail_newest_rows(0, 128).len(), 5);
        let out = page.render(vec![]);
        assert_eq!(painted_ids(&out), [5, 4, 3, 2, 1]);
        let y = |label: &str| visible_text(&out, |s| s == label).unwrap().center().y;
        assert_eq!(y("#4") - y("#5"), packet_list::ROW_HEIGHT);
        assert!(page.app.row_summary_cache.entries.is_empty());
        assert_eq!(
            page.app.viewport_provider.as_ref().unwrap().rows[0].packet_id,
            3
        );
        assert!(page.app.step_packet_selection(&page.ctx, 1));
        assert_eq!(page.app.selected, Some(4));
        page.settle();
        assert_eq!(painted_ids(&page.render(vec![])), [5, 4, 3, 2, 1]);
    }

    #[test]
    fn hover_freezes_live_list_and_resumes_on_leave_while_popup_holds() {
        let mut page = LivePage::new(3, 5);
        page.settle();
        page.render(vec![]);
        // Hovering inside the list freezes live updates without shifting past rows.
        let pointer = page.app.live_list_motion.list_rect.unwrap().center();
        let hovered = page.render(vec![egui::Event::PointerMoved(pointer)]);
        assert!(page.app.live_list_motion.is_detached());
        assert!(page.app.live_list_motion.hover_frozen);
        assert!(page.app.live_list_motion.transient_hold.is_none());
        // No floating pill when pending == 0 (zero idle clutter).
        assert!(visible_text(&hovered, |s| s.starts_with("悬停已定格")).is_none());

        // New packets arrive while hovered -> past rows stay fixed at 0px shift, pill shows +2.
        page.publish();
        let frozen = page.render(vec![egui::Event::PointerMoved(pointer)]);
        assert_eq!(painted_ids(&frozen), [3, 2, 1]);
        assert!(visible_text(&frozen, |s| s == "悬停已定格 · 新到 +2 条").is_some());

        // Opening a context menu / popup holds the visible page steady even after pointer leaves.
        page.ctx
            .memory_mut(|m| m.open_popup(egui::Id::new("paged-test-popup")));
        let held = page.render(vec![egui::Event::PointerGone]);
        assert_eq!(painted_ids(&held), [3, 2, 1]);
        assert!(page.app.live_list_motion.is_detached());

        // Closing the popup while pointer is outside smoothly resumes LiveFollowing.
        page.ctx.memory_mut(|m| m.close_popup());
        assert_eq!(painted_ids(&page.render(vec![])), [5, 4, 3, 2, 1]);
        assert!(!page.app.live_list_motion.is_detached());
        assert!(!page.app.live_list_motion.hover_frozen);
        assert!(page.app.live_list_motion.transient_hold.is_none());
    }

    #[test]
    fn hover_freeze_bounded_future_buffer_and_resume_pill_guard_in_paged_mode() {
        let mut page = LivePage::new(30, 190);
        page.settle();
        let initial = page.render(vec![]);
        assert!(painted_ids(&initial).starts_with(&[30, 29, 28]));
        let pointer = page.app.live_list_motion.list_rect.unwrap().center();
        page.render(vec![egui::Event::PointerMoved(pointer)]);
        assert!(page.app.live_list_motion.hover_frozen);

        // Publish 160 new frames (> FUTURE_BUFFER_LIMIT = 128) while hovered.
        // LivePage::new packs all 160 frames into one synthetic batch capped at IPC_TAIL_BATCH_LIMIT,
        // so push the intervening rows to mirror continuous multi-tick IPC live_tail coverage.
        page.publish();
        {
            let gap: Vec<_> = (31u64..=190)
                .map(|id| {
                    crate::live_tail::extract_live_tail_row(
                        id,
                        &capture_save_test_observation(id),
                    )
                    .unwrap()
                })
                .collect();
            page.app
                .viewport_provider
                .as_mut()
                .unwrap()
                .live_tail
                .push_batch(&gap);
        }
        let frozen = page.render(vec![egui::Event::PointerMoved(pointer)]);
        assert!(painted_ids(&frozen).starts_with(&[30, 29, 28]));
        assert_eq!(page.app.live_list_motion.last_scroll_offset, 0.0);
        assert!(visible_text(&frozen, |s| s == "悬停已定格 · 新到 +160 条").is_some());

        // Upward wheel reveals future rows in bounded chunks, capped at FUTURE_BUFFER_LIMIT (128).
        for _ in 0..16 {
            page.render(vec![
                egui::Event::PointerMoved(pointer),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, 40.0 * packet_list::ROW_HEIGHT),
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            for _ in 0..3 {
                page.render(vec![egui::Event::PointerMoved(pointer)]);
            }
        }
        assert_eq!(
            page.app.live_list_motion.future_revealed,
            FUTURE_BUFFER_LIMIT
        );
        assert!(page.app.live_list_motion.hover_frozen);
        assert_eq!(
            page.app.viewport_provider.as_ref().unwrap().rows[0].packet_id,
            30 + FUTURE_BUFFER_LIMIT as u64
        );

        // Clicking "回到最新" inside pane_rect resumes immediately without re-freezing on the pill.
        let _ = page.click("回到最新");
        assert!(!page.app.live_list_motion.is_detached());
        assert!(page.app.live_list_motion.hover_resume_guard_pos.is_some());
        let resumed = page.render(vec![]);
        assert!(!page.app.live_list_motion.is_detached());
        assert!(painted_ids(&resumed).starts_with(&[190, 189, 188]));
    }

    #[test]
    fn frozen_selection_survives_tail_eviction_and_clears_on_source_change() {
        let mut page = LivePage::new(3, 140);
        page.settle();
        page.app.live_list_motion.manual_pause = true;
        page.render(vec![]);
        page.publish();
        page.settle();
        let provider = page.app.viewport_provider.as_mut().unwrap();
        provider.live_tail.clear();
        let frozen = page.render(vec![]);
        assert_eq!(painted_ids(&frozen), [3, 2, 1]);
        page.click("#3");
        page.settle();
        assert_eq!(page.app.selected, Some(2));
        let detail = page
            .app
            .viewport_provider
            .as_ref()
            .unwrap()
            .detail
            .as_ref()
            .unwrap();
        assert_eq!(detail.row.packet_id, 3);
        assert_eq!(detail.raw, capture_save_test_observation(3).data);
        page.app.load(source::sample(), String::new());
        assert!(!page.app.live_list_motion.is_detached());
        assert!(!page.app.live_list_motion.manual_pause);
    }

    fn browsing_older_rows() -> LivePage {
        let mut page = LivePage::new(400, 402);
        page.settle();
        let first = page.render(vec![]);
        assert!(painted_ids(&first).starts_with(&[400, 399]));
        let motion = &mut page.app.live_list_motion;
        let pointer = motion.list_rect.unwrap().center();
        motion.last_scroll_offset = 126.0 * packet_list::ROW_HEIGHT;
        page.render(vec![
            egui::Event::PointerMoved(pointer),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -30.0),
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        assert!(page.app.live_list_motion.is_detached());
        page.settle();
        page.render(vec![egui::Event::PointerGone]);
        let rows = &page.app.viewport_provider.as_ref().unwrap().rows;
        assert!(rows.last().unwrap().packet_id < 273);
        assert!(rows
            .windows(2)
            .all(|pair| pair[0].packet_id == pair[1].packet_id + 1));
        page
    }

    #[test]
    fn return_to_latest_restores_sqlite_cursor_without_an_append() {
        let mut page = browsing_older_rows();
        assert!(page.app.live_list_motion.is_detached());
        assert!(page.app.viewport_provider.as_ref().unwrap().rows.last().unwrap().packet_id < 273);
        let _ = page.click("回到最新");
        assert!(!page.app.live_list_motion.is_detached());
        assert!(painted_ids(&page.render(vec![])).starts_with(&[400, 399]));
        page.settle();
        assert_eq!(
            page.app.viewport_provider.as_ref().unwrap().rows[0].packet_id,
            400
        );
        assert!(painted_ids(&page.render(vec![])).starts_with(&[400, 399]));
    }

    #[test]
    fn scrolling_beyond_the_live_tail_joins_history_and_preserves_the_anchor() {
        let mut page = browsing_older_rows();
        let before = painted_ids(&page.render(vec![]));
        assert!(before.first().is_some_and(|id| *id < 300));
        page.publish();
        page.settle();
        let after = page.render(vec![]);
        assert_eq!(painted_ids(&after).first(), before.first());
        assert!(visible_text(&after, |s| s.starts_with("已脱离最新 · 距最新 +")).is_some());
        let _ = page.click("回到最新");
        assert!(painted_ids(&page.render(vec![])).starts_with(&[402, 401]));
    }

    #[test]
    fn scope_and_replay_never_mix_preview_rows_into_query_results() {
        let mut page = LivePage::new(3, 5);
        page.settle();
        page.publish();
        page.app.drawer_open = true;
        page.app.selected = Some(4);
        page.app.selection = Some((0.0, 2.0));
        let scoped = page.render(vec![]);
        assert_eq!(painted_ids(&scoped), [3, 2, 1]);
        assert!(visible_text(&scoped, |s| s == "报文 #5 不在当前列表").is_some());
        page.app.selection = None;
        page.app.packet_quick_search = "udp".into();
        assert_eq!(painted_ids(&page.render(vec![])), [3, 2, 1]);
        page.app.packet_quick_search.clear();
        page.app.replay_active = true;
        page.app.viewport_provider.as_mut().unwrap().rows.reverse();
        assert_eq!(painted_ids(&page.render(vec![])), [1, 2, 3]);
        page.app.replay_active = false;
        page.app.follow_live = false;
        assert_eq!(painted_ids(&page.render(vec![])), [3, 2, 1]);
    }

    #[test]
    fn live_tail_badge_and_severity_override_info_until_eviction() {
        use packet_list::RowSeverity::{Error, Normal, Warn};
        use protocol_analyzer_core::l7::L7Protocol;
        let mut page = LivePage::new(3, 4);
        page.settle();
        let p = page.app.viewport_provider.as_mut().unwrap();
        let mut row = p.live_tail_row(3).unwrap().clone();
        p.live_tail.clear();
        row.l7_badge = Some("TLS".into());
        for (code, expected) in [(0, Normal), (1, Warn), (2, Error)] {
            row.severity = code;
            let hint = live_tail_hint(&row, 0.25);
            assert_eq!(hint.severity, expected);
            assert_eq!(hint.jump_flash, 0.25);
            assert_eq!(
                hint.l7_badge,
                Some(("TLS", theme::l7_protocol_color(L7Protocol::Tls)))
            );
        }
        p.live_tail.push_batch(&[row]);
        p.rows[0].summary = "DNS query".into();
        let out = page.render(vec![]);
        assert!(visible_text(&out, |s| s == "TLS").is_some());
        assert!(!page.app.row_summary_cache.entries.contains_key(&2));
        page.app
            .viewport_provider
            .as_mut()
            .unwrap()
            .live_tail
            .clear();
        let out = page.render(vec![]);
        assert!(visible_text(&out, |s| s == "DNS").is_some());
        assert_eq!(
            page.app.row_summary_cache.entries[&2].l7_badge,
            Some(L7Protocol::Dns)
        );
    }

    #[test]
    fn sync_local_viewport_overlays_live_tail_once_per_sqlite_watermark() {
        let mut page = LivePage::new(3, 5);
        page.settle();
        let base = page
            .app
            .viewport_provider
            .as_ref()
            .unwrap()
            .viewport
            .clone()
            .unwrap();
        let totals = |bins: &timeline_ui::TimelineProtocolBins| {
            let count =
                |series: &[(String, Vec<usize>)]| series.iter().flat_map(|(_, v)| v).sum::<usize>();
            (
                count(&bins.protocols),
                count(bins.wire_bytes.as_deref().unwrap()),
            )
        };
        let bytes = capture_save_test_observation(1).original_len as usize;
        assert_eq!(totals(&base), (3, 3 * bytes));
        page.publish();
        page.app.sync_local_viewport(&page.ctx);
        assert_eq!(
            totals(
                page.app
                    .viewport_provider
                    .as_ref()
                    .unwrap()
                    .frame
                    .detail
                    .as_ref()
                    .unwrap()
            ),
            (5, 5 * bytes)
        );
        page.settle();
        let p = page.app.viewport_provider.as_mut().unwrap();
        assert_eq!(p.viewport_through_id, 5);
        assert_eq!(totals(p.frame.detail.as_ref().unwrap()), (5, 5 * bytes));
        // Hold the completed bins at the old watermark for repeated UI passes,
        // without relying on how quickly the worker answers on this machine.
        p.viewport = Some(base);
        p.viewport_through_id = 3;
        for _ in 0..3 {
            page.app.sync_local_viewport(&page.ctx);
            let frame = timeline_ui::remote_timeline_frame(&page.ctx).unwrap();
            assert_eq!(totals(frame.detail.as_ref().unwrap()), (5, 5 * bytes));
            let p = page.app.viewport_provider.as_ref().unwrap();
            assert_eq!(totals(p.viewport.as_ref().unwrap()), (3, 3 * bytes));
            assert_eq!(p.viewport_through_id, 3);
        }
        page.app.follow_live = false;
        page.app.sync_local_viewport(&page.ctx);
        let frame = timeline_ui::remote_timeline_frame(&page.ctx).unwrap();
        assert_eq!(totals(frame.detail.as_ref().unwrap()), (3, 3 * bytes));
    }
}

#[test]
fn paged_list_arrival_uses_bounded_integer_slide_and_cubic_fade() {
    let ctx = egui::Context::default();
    let start = Instant::now();
    let mut motion = LiveListMotionState {
        last_top_id: Some(4),
        ..Default::default()
    };
    let _ = ctx.run(
        egui::RawInput {
            time: Some(1.0),
            ..Default::default()
        },
        |ctx| {
            let mut sample =
                |ms| motion.arrival_motion(ctx, start + Duration::from_millis(ms), Some(12), 8);
            assert_eq!(sample(0), (2.0 * packet_list::ROW_HEIGHT, 1.0));
            let (slide, fade) = sample(70);
            assert_eq!(slide, (0.25 * packet_list::ROW_HEIGHT).round());
            assert!(fade > 0.0 && fade < 1.0);
            assert_eq!(sample(140).0, 0.0);
            assert!((sample(225).1 - 0.125).abs() < 1e-6);
            assert_eq!(sample(450), (0.0, 0.0));
            assert!(motion.batch_time.is_none());
        },
    );
}

#[test]
fn indexed_live_packet_list_freezes_pages_and_scroll_ordinals_across_late_appends() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let ctx = timeline_test_context();
    let mut app = test_app();
    let mut session = Session::new_live(SourceMetadata {
        backend: "indexed packet list test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50000, 88, b"payload");
    let observe = |ticks| Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session
        .append_live((0..520).map(observe).collect())
        .unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    app.view = (0.0, 600.0);
    app.packet_quick_search = "udp".into();
    app.rebuild_filter();
    app.live_list_motion.manual_pause = true;
    let render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 640.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    render(&mut app);
    assert!(matches!(
        app.live_list_motion.mode,
        LiveListMode::Detached {
            anchor_packet_id: 519,
            manual_pause: true,
            ..
        }
    ));

    // Appending newer packets does NOT push past rows down or shift scroll_y while frozen:
    // the resident ceiling holds anchor 519 at row 0 (0 px shift) and reports +1 newer packet.
    app.session
        .append_live(vec![observe(540), observe(505)])
        .unwrap();
    app.rebuild_filter();
    let paused = render(&mut app);
    assert_eq!(app.filtered_len(), 522);
    assert_eq!(app.packet_list_len(), 522);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(521));
    assert_eq!(app.live_list_motion.last_scroll_offset, 0.0);
    assert!(visible_text(&paused, |t| t == "#520").is_some());
    assert!(visible_text(&paused, |t| t == "#521").is_none());
    assert!(visible_text(&paused, |t| t == "已暂停刷新 · 新增 +1 条").is_some());

    // Live full-history mode does NOT crop old packets off the bottom when view slides.
    app.view = (10.0, 610.0);
    app.rebuild_filter();
    render(&mut app);
    assert_eq!(app.packet_list_len(), 522);

    app.live_list_motion.manual_pause = false;
    render(&mut app);
    assert!(!app.live_list_motion.is_detached());
    assert!(app.live_list_motion.resident_ceiling_len.is_none());
    assert_eq!(app.live_list_motion.last_scroll_offset, 0.0);
    assert_eq!(app.packet_list_len(), 522);
    assert_eq!(app.displayed_packet_page(0, 1, true), [520]);
}

fn synth_eth_ipv4_tcp(
    src_port: u16,
    dst_port: u16,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 20 + payload.len()) as u16;
    let mut frame = Vec::with_capacity(14 + usize::from(total_len));
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[10, 0, 0, 2]);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1000u32.to_be_bytes());
    frame.extend_from_slice(
        &if flags & 0x12 == 0x12 {
            1001_u32
        } else {
            2000_u32
        }
        .to_be_bytes(),
    );
    frame.push(0x50);
    frame.push(flags);
    frame.extend_from_slice(&window.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(payload);
    frame
}

fn synth_eth_ipv4_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + usize::from(total_len));
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x02, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[10, 0, 0, 2]);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(payload);
    frame
}

// A preempted test process can legitimately exhaust the per-pass budget
// after the first observation. Progress one egui pass at a time, just like
// a visible workspace. Do not pin the old Arc while the builder advances.
fn finish_relation_slices(app: &mut Analyzer, ctx: &egui::Context) -> Arc<SessionRelations> {
    for _ in 0..=app.session.packets.len() {
        let result = app.current_relations(ctx);
        if !app.relations_cache.as_ref().unwrap().catching_up {
            return result;
        }
        drop(result);
        let _ = ctx.run(Default::default(), |_| {});
    }
    panic!("relation builder made no progress");
}

#[test]
fn analyzer_relations_surface_dns_rtt_and_jump_to_the_causal_peer() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let mut app = test_app();
    app.load(source::open(&fixture).unwrap(), String::new());
    let ctx = egui::Context::default();
    let relations = finish_relation_slices(&mut app, &ctx);
    assert!(Arc::ptr_eq(&relations, &app.current_relations(&ctx)));
    assert_eq!(
        relations.resolve_ip_str("192.0.2.1:443"),
        Some("www.example.com")
    );
    let link = relations.causal_link(0).unwrap();
    assert_eq!((link.peer_index, link.rtt_us), (1, Some(1_000_000)));
    let raw = app.session.raw(0).unwrap();
    let row = compute_row_summary_entry(
        "UDP",
        "",
        Some(raw.len()),
        raw.len() as u32,
        Some(1),
        Some(&raw),
    );
    assert!(row.tag(&relations, 0).unwrap().ends_with(" · 1.00 s"));

    app.activate_frame(0);
    app.refresh_detail_snapshot();
    theme::install_numeric_font(&ctx);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(420.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.inspector(ui));
            },
        )
    };
    let output = render(&mut app, vec![]);
    let pos = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == link.label => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .expect("visible causal link");
    for pressed in [true, false] {
        render(
            &mut app,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
    }
    assert_eq!(app.selected, Some(link.peer_index));
    assert_eq!(app.pending_scroll_to_selected, Some(link.peer_index));
    assert_eq!(app.detail_snapshot.as_ref().unwrap().index, link.peer_index);

    app.load(source::open(&fixture).unwrap(), String::new());
    assert!(app.relations_cache.is_none());
    assert!(!Arc::ptr_eq(&relations, &app.current_relations(&ctx)));
}

#[test]
fn live_relations_extend_the_same_cache_and_match_across_batches() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use CausalKind::*;

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let dns = source::open(&fixture).unwrap();
    let observe = |index: u64, data: Vec<u8>| Observation {
        timestamp_ticks: Some(index * 1_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data,
    };
    let mut syn_ack = synth_eth_ipv4_tcp(443, 50500, 0x12, 4096, &[]);
    syn_ack.swap(29, 33);
    let mut echo = synth_eth_ipv4_udp(0, 0, &[]);
    echo[23] = 1;
    echo[34..42].copy_from_slice(&[8, 0, 0, 0, 1, 2, 0, 7]);
    let mut echo_reply = echo.clone();
    echo_reply[34] = 0;
    echo_reply.swap(29, 33);

    let mut app = test_app();
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(vec![
            observe(1, dns.raw(0).unwrap()),
            observe(2, vec![0; 60]),
            observe(3, synth_eth_ipv4_tcp(50500, 443, 0x02, 4096, &[])),
            observe(4, echo),
        ])
        .unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    let ctx = egui::Context::default();
    let allocation = {
        let relations = finish_relation_slices(&mut app, &ctx);
        assert!(relations.links.is_empty());
        assert_eq!(app.relations_cache.as_ref().unwrap().processed_len, 4);
        Arc::as_ptr(&relations)
    };

    app.session
        .append_live(vec![observe(5, dns.raw(1).unwrap()), observe(6, syn_ack)])
        .unwrap();
    app.relations_cache.as_mut().unwrap().built_at = Instant::now() + LIVE_RELATIONS_INTERVAL;
    assert!(app.current_relations(&ctx).links.is_empty());
    assert_eq!(app.relations_cache.as_ref().unwrap().processed_len, 4);

    let _ = ctx.run(Default::default(), |_| {});
    app.relations_cache.as_mut().unwrap().built_at = Instant::now() - LIVE_RELATIONS_INTERVAL;
    let dns_label_allocation = {
        let relations = finish_relation_slices(&mut app, &ctx);
        assert_eq!(Arc::as_ptr(&relations), allocation);
        assert_eq!(app.relations_cache.as_ref().unwrap().processed_len, 6);
        assert_eq!(relations.links.len(), 4);
        relations.causal_link(0).unwrap().label.as_ptr()
    };

    app.session
        .append_live(vec![observe(7, echo_reply)])
        .unwrap();
    let _ = ctx.run(Default::default(), |_| {});
    app.relations_cache.as_mut().unwrap().built_at = Instant::now() - LIVE_RELATIONS_INTERVAL;
    let relations = finish_relation_slices(&mut app, &ctx);
    assert_eq!(Arc::as_ptr(&relations), allocation);
    assert_eq!(app.relations_cache.as_ref().unwrap().processed_len, 7);
    assert_eq!(
        relations.causal_link(0).unwrap().label.as_ptr(),
        dns_label_allocation
    );
    assert_eq!(
        relations.resolve_ip_str("192.0.2.1"),
        Some("www.example.com")
    );
    assert_eq!(relations.links.len(), 6);
    for (index, peer, kind, rtt) in [
        (0, 4, DnsRequestToResponse, 4_000),
        (4, 0, DnsResponseToRequest, 4_000),
        (2, 5, TcpSynToSynAck, 3_000),
        (5, 2, TcpSynAckToSyn, 3_000),
        (3, 6, IcmpRequestToReply, 3_000),
        (6, 3, IcmpReplyToRequest, 3_000),
    ] {
        let link = relations.causal_link(index).unwrap();
        assert_eq!(
            (link.peer_index, link.kind, link.rtt_us),
            (peer, kind, Some(rtt))
        );
    }
    assert!(
        relations.flow_rtt_us.is_empty(),
        "live relations retain per-frame RTT without unbounded pair aggregates"
    );
}

#[test]
fn relations_watermark_and_topology_rtt_respect_interface_and_observation_scope() {
    use protocol_analyzer_core::{Observation, PacketDirection, SourceMetadata};

    let mut session = Session::new_live(SourceMetadata {
        backend: "relation integration test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let handshake = |ticks, port, reply, interface_id| {
        let mut data = if reply {
            synth_eth_ipv4_tcp(443, port, 0x12, 4096, &[])
        } else {
            synth_eth_ipv4_tcp(port, 443, 0x02, 4096, &[])
        };
        if reply {
            data.swap(29, 33);
        }
        let mut frame = attributed_test_frame(Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(0),
            interface_id,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        });
        frame.direction = Some(if reply {
            PacketDirection::Inbound
        } else {
            PacketDirection::Outbound
        });
        frame
    };
    session
        .append_live_evidenced(vec![
            handshake(0, 50500, false, 0),
            handshake(10, 50501, false, 0),
            handshake(20, 50501, true, 0),
            handshake(30, 50500, true, 0),
            handshake(40, 50502, false, 0),
            handshake(45, 50502, true, 1),
        ])
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.selection = Some((0.01, 0.035));
    app.rebuild_filter();
    let ctx = egui::Context::default();
    // Relations are intentionally budgeted per pass. A cold read or a
    // preemption must not turn an unfinished pass into an empty snapshot.
    for _ in 0..=app.session.packets.len() {
        let _=ctx.run(Default::default(),|ctx| { app.current_relations(ctx); });
        if app.relations_cache.as_ref().is_some_and(|cache| !cache.catching_up) { break; }
    }
    assert_eq!(app.relations_cache.as_ref().unwrap().processed_len,app.session.packets.len());
    let snapshot = app.current_relations(&ctx);
    assert_eq!(snapshot.links.len(), 4);
    assert!(!snapshot.causal_link(1).unwrap().counts_for_rtt);
    assert!(snapshot.causal_link(2).unwrap().counts_for_rtt);
    // Both ends of the 10 ms pair are in range, with only the response of the 30 ms pair.
    let graph = app.current_topology(&ctx);
    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].avg_rtt_ms, Some(20.0));

    let window = RelationsLimits::live_default().max_link_window.unwrap();
    app.session
        .append_live(
            (0..=window)
                .map(|_| Observation {
                    timestamp_ticks: None,
                    ticks_per_second: None,
                    timestamp_offset_seconds: None,
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: 60,
                    data: vec![0; 60],
                })
                .collect(),
        )
        .unwrap();
    assert!(app.session.packets[6..]
        .iter()
        .all(|packet| packet.protocol == "Ethernet"));
    while app.relations_cache.as_ref().unwrap().processed_len < app.session.packets.len() {
        let _ = ctx.run(Default::default(), |ctx| {
            app.current_relations(ctx);
        });
    }
    assert!(app.current_relations(&ctx).links.is_empty());
    assert_eq!(snapshot.links.len(), 4);
}

#[test]
fn out_of_window_dns_answer_relabels_cached_section_topology_on_next_pass() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let dns = source::open(&fixture).unwrap();
    let observation = |data: Vec<u8>, ticks| Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 3,
        linktype: 1,
        original_len: data.len() as u32,
        data,
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "cached topology test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let mut payload = synth_eth_ipv4_tcp(50500, 443, 0x02, 4096, &[]);
    payload[30..34].copy_from_slice(&[192, 0, 2, 1]);
    session
        .append_live(vec![
            observation(payload, 0),
            observation(dns.raw(0).unwrap(), 5),
        ])
        .unwrap();
    session.select_section(3);
    let mut app = test_app();
    app.load(session, String::new());
    app.follow_live = false;
    app.view = (0.0, 1.0);
    app.selection = Some((0.0, 1.0));
    app.rebuild_filter();
    let ctx = egui::Context::default();
    let _ = ctx.run(Default::default(), |ctx| {
        let graph = app.current_topology(ctx);
        assert_eq!(graph.total_frames, 1);
        assert!(graph
            .right_nodes
            .iter()
            .any(|node| node.title == "192.0.2.1"));
    });
    let cache = app.topology_cache.as_ref().unwrap();
    assert!(!cache.relations_pending);
    let built_at = cache.built_at;
    let old_revision = cache.relations_revision;
    // Let the usual live relations throttle elapse without sleeping in the test.
    app.relations_cache.as_mut().unwrap().built_at -= LIVE_RELATIONS_INTERVAL;
    app.session
        .append_live(vec![observation(dns.raw(1).unwrap(), 6)])
        .unwrap();
    app.rebuild_filter();
    let _ = ctx.run(Default::default(), |ctx| {
        let graph = app.current_topology(ctx);
        assert_eq!(graph.total_frames, 1);
        assert!(graph
            .right_nodes
            .iter()
            .any(|node| { node.key == "192.0.2.1" && node.title == "www.example.com" }));
    });
    let cache = app.topology_cache.as_ref().unwrap();
    assert_eq!(cache.relations_revision, app.session.data_revision());
    assert_ne!(cache.relations_revision, old_revision);
    assert_eq!(
        cache.built_at, built_at,
        "labels refresh without rebuilding the graph"
    );
}

#[test]
fn offline_relations_first_pass_is_sliced_and_keeps_full_history() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let capture = protocol_analyzer_core::Capture::open(&fixture).unwrap();
    let mut bytes = std::fs::read(&fixture).unwrap();
    let records = bytes[24..].to_vec();
    // Repeat valid classic-PCAP records without introducing a new interface or section.
    for _ in 0..(LIVE_RELATIONS_PASS_FRAMES / capture.packets.len() + 1) {
        bytes.extend_from_slice(&records);
    }
    let mut app = test_app();
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes).unwrap()),
        String::new(),
    );
    let ctx = egui::Context::default();
    assert_eq!(app.current_topology(&ctx).total_frames, 0);
    let cache = app.relations_cache.as_ref().unwrap();
    let first = cache.processed_len;
    assert!(
        !cache.bounded && cache.catching_up && (1..=LIVE_RELATIONS_PASS_FRAMES).contains(&first)
    );
    app.current_relations(&ctx);
    assert_eq!(app.relations_cache.as_ref().unwrap().processed_len, first);
    while app.relations_cache.as_ref().unwrap().catching_up {
        let _ = ctx.run(Default::default(), |ctx| {
            app.current_relations(ctx);
        });
    }
    assert!(app.current_relations(&ctx).causal_link(0).is_some());
}

#[test]
fn stopped_live_relations_publish_only_processed_frames_and_resume_without_rebuilding() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let ctx = egui::Context::default();
    let mut app = test_app();
    let mut session = Session::new_live(SourceMetadata {
        backend: "relations budget test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let len = LIVE_RELATIONS_PASS_FRAMES * 2 + 3;
    let data = synth_eth_ipv4_udp(50500, 88, &[]);
    session
        .append_live(
            (0..len)
                .map(|id| Observation {
                    timestamp_ticks: Some(id as u64),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: data.len() as u32,
                    data: data.clone(),
                })
                .collect(),
        )
        .unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    let allocation = Arc::as_ptr(&app.current_relations(&ctx));
    let first = app.relations_cache.as_ref().unwrap().processed_len;
    assert!((1..=LIVE_RELATIONS_PASS_FRAMES).contains(&first));
    let cache = app.relations_cache.as_ref().unwrap();
    assert!(cache.revision.includes(first - 1));
    assert!(!cache.revision.includes(first));
    assert_eq!(Arc::as_ptr(&app.current_relations(&ctx)), allocation);
    assert_eq!(app.relations_cache.as_ref().unwrap().processed_len, first);
    app.remote_appending = false;
    app.session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    let mut previous = first;
    while previous < len {
        let _ = ctx.run(Default::default(), |_| {});
        assert_eq!(Arc::as_ptr(&app.current_relations(&ctx)), allocation);
        let cache = app.relations_cache.as_ref().unwrap();
        assert!(cache.bounded);
        assert!((1..=LIVE_RELATIONS_PASS_FRAMES).contains(&(cache.processed_len - previous)));
        previous = cache.processed_len;
    }
    assert_eq!(
        app.relations_cache.as_ref().unwrap().revision,
        app.session.data_revision()
    );
}

#[test]
fn large_live_topology_throttles_follow_updates_and_refreshes_on_interaction() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let observe = |index| {
        let data = synth_eth_ipv4_udp(50500, 88, &[]);
        Observation {
            timestamp_ticks: Some(index as u64),
            ticks_per_second: Some(10_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    };
    const SMALL_LIVE_ROWS: usize = 128;
    session
        .append_live((0..SMALL_LIVE_ROWS).map(observe).collect())
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    app.view = (-1.0, 7.0);
    let ctx = egui::Context::default();
    app.current_topology(&ctx);
    let cache = app.topology_cache.as_mut().unwrap();
    assert_eq!(cache.row_count, SMALL_LIVE_ROWS);
    let initial_range = cache.key.range_bits;
    let initial_revision = cache.key.data_revision;
    let within_interval = Instant::now() + LIVE_TOPOLOGY_INTERVAL;
    cache.built_at = within_interval;

    app.session
        .append_live(vec![observe(SMALL_LIVE_ROWS)])
        .unwrap();
    let advanced_view = (-0.875, 7.125);
    app.view = advanced_view;
    assert_eq!(app.current_topology(&ctx).view_range, Some(advanced_view));
    let cache = app.topology_cache.as_mut().unwrap();
    assert_eq!(cache.key.range_bits, initial_range);
    assert_eq!(cache.key.data_revision, initial_revision);
    cache.built_at = Instant::now() - LIVE_TOPOLOGY_INTERVAL;
    app.current_topology(&ctx);
    let cache = app.topology_cache.as_mut().unwrap();
    assert_ne!(cache.key.range_bits, initial_range);
    assert_eq!(cache.key.data_revision, app.session.data_revision());
    cache.built_at = within_interval;

    app.view = (-0.875, 3.125);
    app.current_topology(&ctx);
    let cache = app.topology_cache.as_mut().unwrap();
    assert_eq!(cache.view_span, 4.0);
    cache.built_at = within_interval;

    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    assert!(app.current_topology(&ctx).has_active_filter);
    app.topology_cache.as_mut().unwrap().built_at = within_interval;

    app.follow_live = false;
    app.view = (-0.75, 3.25);
    app.current_topology(&ctx);
    assert_eq!(
        app.topology_cache.as_ref().unwrap().key.range_bits.0,
        app.view.0.to_bits()
    );
    app.selection = Some((0.0, 0.1));
    assert_eq!(app.current_topology(&ctx).selection, Some((0.0, 0.1)));
}

#[test]
fn historical_topology_reuses_the_graph_until_its_query_span_changes() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = |ticks| {
        let data = synth_eth_ipv4_udp(50500, 88, &[]);
        Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    };
    session
        .append_live(vec![frame(0), frame(1500), frame(10_000)])
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = false;
    app.view = (0.0, 4.0);
    app.selection = Some((1.0, 2.0));
    app.rebuild_filter();
    let ctx = egui::Context::default();
    app.current_topology(&ctx);
    let built_at = Instant::now() - Duration::from_secs(1);
    app.topology_cache.as_mut().unwrap().built_at = built_at;

    app.session.append_live(vec![frame(11_000)]).unwrap();
    app.rebuild_filter();
    assert_eq!(app.current_topology(&ctx).total_frames, 1);
    let cache = app.topology_cache.as_ref().unwrap();
    assert_eq!(cache.built_at, built_at);
    assert_eq!(cache.key.data_revision, app.session.data_revision());
    let rows = cache.row_count;

    app.session.append_live(vec![frame(3500)]).unwrap();
    app.rebuild_filter();
    assert_eq!(app.current_topology(&ctx).total_frames, 1);
    let cache = app.topology_cache.as_ref().unwrap();
    assert_ne!(cache.built_at, built_at);
    assert_eq!(cache.row_count, rows + 1);
}

#[test]
fn topology_renders_scoped_traffic_and_routes_workbench_actions() {
    use protocol_analyzer_core::{Observation, PacketDirection, SourceMetadata};
    use topology_ui::TopologyInteractiveAction as TopologyAction;
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let host = b"api.example";
    let mut hello = vec![3, 3];
    hello.extend([0; 32]);
    hello.extend([0, 0, 2, 0x13, 1, 1, 0]);
    hello.extend(((host.len() + 9) as u16).to_be_bytes());
    hello.extend([0, 0]);
    hello.extend(((host.len() + 5) as u16).to_be_bytes());
    hello.extend(((host.len() + 3) as u16).to_be_bytes());
    hello.push(0);
    hello.extend((host.len() as u16).to_be_bytes());
    hello.extend(host);
    let mut tls = vec![
        22,
        3,
        3,
        0,
        (hello.len() + 4) as u8,
        1,
        0,
        0,
        hello.len() as u8,
    ];
    tls.extend(hello);

    let mut reply = synth_eth_ipv4_tcp(443, 50500, 0x04, 4096, &[]);
    reply[29] = 2;
    reply[33] = 1;
    let mut unrelated = synth_eth_ipv4_udp(50501, 88, b"other");
    unrelated[33] = 3;
    let frames = [
        synth_eth_ipv4_tcp(50500, 443, 0x18, 4096, &tls),
        reply,
        unrelated,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, data)| {
        let mut frame = attributed_test_frame(Observation {
            timestamp_ticks: Some(index as u64),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        });
        frame.direction = Some(if index == 1 {
            PacketDirection::Inbound
        } else {
            PacketDirection::Outbound
        });
        if index != 0 {
            let attribution = frame.attribution.as_mut().unwrap();
            let mut identity = attribution.process.take().unwrap();
            if index == 2 {
                identity.name = Some("other-process".into());
                attribution.process = Some(identity);
            } else {
                attribution.effective_process = Some(identity);
            }
        }
        frame
    })
    .collect();
    session.append_live_evidenced(frames).unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    let ctx = egui::Context::default();
    app.execute_palette_command(&ctx, command_palette::Command::ShowTopology);
    assert_eq!(app.main_view, MainView::Topology);
    assert_eq!(
        finish_relation_slices(&mut app, &ctx).resolve_ip_str("10.0.0.2"),
        Some("api.example")
    );

    app.selection = Some((0.0, 2.0));
    app.rebuild_filter();
    let graph = app.current_topology(&ctx);
    assert_eq!(graph.total_frames, 2);
    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].errors, 1);
    assert_eq!(graph.right_nodes[0].title, "api.example");
    assert_eq!(graph.right_nodes[0].subtitle.as_deref(), Some("10.0.0.2"));
    let render = |app: &mut Analyzer, time, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 520.0))),
                time: Some(time),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.show_main_workspace(ui, false));
            },
        )
    };
    let output = render(&mut app, 0.0, vec![]);
    assert!(output.shapes.iter().any(|shape| {
        matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "api.example")
    }));
    app.selection = None;
    app.rebuild_filter();
    assert_eq!(app.current_topology(&ctx).total_frames, 3);
    let expanded = render(&mut app, 0.1, vec![]);
    let node = visible_text(&expanded, |text| text == "test-process")
        .unwrap()
        .center();
    render(
        &mut app,
        0.2,
        timeline_pointer(node, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        0.3,
        timeline_pointer(node, egui::PointerButton::Primary, false),
    );
    // The topology waits for the double-click interval before toggling.
    render(&mut app, 1.0, vec![]);
    assert_eq!(app.filtered_page(0, 3), vec![0]);
    assert_eq!(app.main_view, MainView::Topology);
    let (processes, _, _) =
        workbench_integration::active_topology_selections(&ctx, app.session_generation);
    assert!(processes.contains("test-process"));
    let graph = app.current_topology(&ctx);
    assert!(graph.has_active_filter);
    assert_eq!((graph.matched_frames_total, graph.total_frames), (1, 3));
    assert!(graph.edges.iter().any(|edge| edge.matched_frames == 0));
    app.apply_packet_filters(PacketFilterSet::default());
    app.apply_topology_action(&ctx, TopologyAction::ToggleHost("10.0.0.2".into()));
    assert_eq!(app.filtered_page(0, 3), vec![0, 1]);
    app.apply_topology_action(
        &ctx,
        TopologyAction::InspectNode {
            is_process: false,
            key: "10.0.0.2".into(),
            sample_frame: 0,
        },
    );
    assert_eq!(app.main_view, MainView::Packets);
    assert_eq!(app.pending_scroll_to_selected, Some(0));
    assert!(app.drawer_open);
    app.switch_analysis(&ctx, inspector_ui::AnalysisMode::Topology);
    let filters = app.packet_filters.clone();
    app.packet_quick_search = "10.0.0.255".into();
    app.set_scope(TrackScope::App(None));
    app.selection = Some((0.0, 2.0));
    app.rebuild_filter();
    let before = (app.filtered_page(0, 3), app.view, app.selection);
    assert!(before.0.is_empty());
    for (action, frame) in [
        (
            TopologyAction::InspectNode {
                is_process: false,
                key: "10.0.0.2".into(),
                sample_frame: 0,
            },
            0,
        ),
        (
            TopologyAction::InspectPair {
                process: Some("test-process".into()),
                remote_ip: "10.0.0.2".into(),
                sample_frame: 1,
            },
            1,
        ),
    ] {
        app.drawer_open = false;
        app.apply_topology_action(&ctx, action);
        assert!(app.drawer_open);
        assert_eq!(app.selected, Some(frame));
        assert_eq!(app.main_view, MainView::Topology);
        assert_eq!(app.packet_filters, filters);
        assert_eq!(app.packet_quick_search, "10.0.0.255");
        assert!(app.track_scope == TrackScope::App(None));
        assert_eq!((app.filtered_page(0, 3), app.view, app.selection), before);
    }
    let pinned_filter = app.topology_filter(Some("test-process".into()), Some("10.0.0.2".into()));
    let pin = TopologyAction::PinTrack {
        label: "API".into(),
        process: Some("test-process".into()),
        remote_ip: Some("10.0.0.2".into()),
    };
    assert!(!app.timeline_tracks_expanded);
    app.apply_topology_action(&ctx, pin.clone());
    assert!(app.timeline_tracks_expanded);
    app.apply_topology_action(&ctx, pin);
    assert_eq!(app.custom_tracks.len(), 1);
    let track = &app.custom_tracks[0];
    assert!(track.visible);
    assert_eq!(app.reveal_custom_track, Some(track.id));
    assert_eq!(track.filter, pinned_filter);
}

#[test]
fn unattributed_topology_click_updates_the_filter_banner_and_packet_counts() {
    let mut app = focus_context_test_app();
    let ctx = timeline_test_context();
    let render = |app: &mut Analyzer, events| render_focus_context_workspace(app, &ctx, events).0;
    let initial = render(&mut app, vec![]);
    let node = visible_text(&initial, |text| text == "未归属流量")
        .unwrap()
        .center();
    render(
        &mut app,
        timeline_pointer(node, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(node, egui::PointerButton::Primary, false),
    );
    let filtered = render(&mut app, vec![]);

    assert!(workbench_integration::is_unattributed_selected(
        &ctx,
        app.session_generation
    ));
    assert_eq!(app.filtered_page(0, 3), [1]);
    assert!(visible_text(&filtered, |text| text == "应用: 未归属流量  ×").is_some());
    assert!(visible_text(&filtered, |text| text == "报文").is_some());
    assert!(visible_text(&filtered, |text| text == "命中 1 / 3 帧").is_some());

    let sparkline = |app: &mut Analyzer| {
        let graph = app.current_topology(&ctx);
        let node = graph
            .left_nodes
            .iter()
            .find(|node| node.key == topology_ui::UNATTRIBUTED_NODE_KEY)
            .unwrap();
        assert!(node.selected);
        (graph.spark_grid.unwrap(), node.spark_matched.clone())
    };
    app.view = (0.01, 3.01);
    let before = sparkline(&mut app);
    assert_eq!(before.1.iter().flatten().sum::<usize>(), 1);
    assert_eq!(
        before.1[before.0.bin_index(1.0).unwrap()][protocol_bucket("UDP")],
        1
    );
    // A retained selection keeps the packet scope unchanged while the plot pans.
    app.view = (0.02, 3.02);
    let after = sparkline(&mut app);
    assert_eq!(before, after);

    app.apply_topology_action(
        &ctx,
        topology_ui::TopologyInteractiveAction::ToggleProcess(
            topology_ui::UNATTRIBUTED_NODE_KEY.into(),
        ),
    );
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.filtered_page(0, 3), [0, 1, 2]);
}

#[test]
fn topology_noise_exclusions_remove_nodes_and_banner_chips_restore_them() {
    use topology_ui::TopologyInteractiveAction::{
        ExcludeHost, ExcludeProcess, ExcludeUnattributed,
    };
    use topology_ui::UNATTRIBUTED_NODE_KEY;

    let mut app = focus_context_test_app();
    let mut named = attributed_test_frame(capture_save_test_observation(2));
    let process = named
        .attribution
        .as_mut()
        .unwrap()
        .process
        .as_mut()
        .unwrap();
    process.pid = Some(142);
    process.name = Some(UNATTRIBUTED_NODE_KEY.into());
    app.session.append_live_evidenced(vec![named]).unwrap();
    app.rebuild_filter();
    let ctx = timeline_test_context();
    let render = |app: &mut Analyzer, events| render_focus_context_workspace(app, &ctx, events).0;
    for (action, label) in [
        (
            ExcludeProcess("test-process".into()),
            "排除应用: test-process",
        ),
        (
            ExcludeProcess(UNATTRIBUTED_NODE_KEY.into()),
            "排除应用: __unattributed__",
        ),
        (ExcludeUnattributed, "排除应用: 未归属流量"),
        (ExcludeHost("10.0.0.2".into()), "排除主机: 10.0.0.2"),
    ] {
        let node_present = |app: &mut Analyzer| {
            let graph = app.current_topology(&ctx);
            match &action {
                ExcludeProcess(name) => graph
                    .left_nodes
                    .iter()
                    .any(|n| n.is_process && n.key == *name),
                ExcludeUnattributed => graph.left_nodes.iter().any(|n| n.is_unattributed),
                ExcludeHost(ip) => graph.right_nodes.iter().any(|n| n.key == *ip),
                _ => unreachable!(),
            }
        };
        render(&mut app, vec![]);
        assert!(node_present(&mut app), "{label}");
        app.apply_topology_action(&ctx, action.clone());
        assert!(!node_present(&mut app), "{label}");
        match &action {
            ExcludeProcess(name) if name == UNATTRIBUTED_NODE_KEY => {
                assert_eq!(app.filtered_page(0, 4), [0, 1, 2])
            }
            ExcludeUnattributed => assert_eq!(app.filtered_page(0, 4), [0, 2, 4]),
            _ => {}
        }
        assert_eq!(app.main_view, MainView::Topology);

        let filtered = render(&mut app, vec![]);
        let chip = visible_text(&filtered, |text| {
            text.starts_with(label) && text.ends_with('×')
        })
        .unwrap_or_else(|| panic!("missing exclusion chip: {label}"))
        .center();
        for pressed in [true, false] {
            render(
                &mut app,
                timeline_pointer(chip, egui::PointerButton::Primary, pressed),
            );
        }
        assert!(app.packet_filters.is_empty());
        assert!(node_present(&mut app), "{label}");
        assert_eq!(app.filtered_page(0, 4), [0, 1, 2, 4]);
        assert_eq!(app.main_view, MainView::Topology);
    }
}

#[test]
fn topology_grid_reads_boundary_packets_without_changing_selection_totals() {
    let mut app = focus_context_test_app();
    let ctx = timeline_test_context();
    app.selection = Some((0.5, 2.5));
    app.view = (0.01, 2.99);
    app.chart_style = ChartStyle::Smooth;
    test_protocol_filter(&mut app, FilterPredicate::Protocol("TCP".into()));
    app.rebuild_filter();
    let graph = app.current_topology(&ctx);
    let grid = graph.spark_grid.unwrap();
    let tcp = protocol_bucket("TCP");
    assert_eq!((graph.matched_frames_total, graph.total_frames), (1, 2));
    let node = graph
        .left_nodes
        .iter()
        .find(|node| node.is_process)
        .unwrap();
    assert_eq!((node.matched_frames, node.frames), (1, 1));
    assert_eq!(node.spark_matched[grid.bin_index(0.0).unwrap()][tcp], 1);

    app.view = (0.01, 3.01);
    let graph = app.current_topology(&ctx);
    let grid = graph.spark_grid.unwrap();
    let node = graph
        .left_nodes
        .iter()
        .find(|node| node.is_process)
        .unwrap();
    assert_eq!(node.spark_total[grid.bin_index(3.0).unwrap()][tcp], 1);
    assert_eq!(node.spark_matched.iter().flatten().sum::<usize>(), 3);
    assert_eq!((node.matched_frames, node.frames), (1, 1));
    assert_eq!(graph.spark_style, ChartStyle::Smooth as u8);
    assert_eq!(graph.live_bounds, Some((0.0, 3.0)));
    app.chart_style = ChartStyle::Bars;
    let graph = app.current_topology(&ctx);
    assert_eq!(graph.spark_grid, Some(grid));
    assert_eq!(graph.spark_style, ChartStyle::Bars as u8);
}

#[test]
fn workbench_banner_spans_tabs_and_jumps_to_the_matching_packets() {
    let ctx = timeline_test_context();
    let mut app = focus_context_test_app();
    let views = [MainView::Topology, MainView::Packets, MainView::Diagnostics];
    let blank_top = render_focus_context_workspace(&mut app, &ctx, vec![]).1;
    for view in views {
        app.switch_main_view(&ctx, view);
        let (output, top) = render_focus_context_workspace(&mut app, &ctx, vec![]);
        assert_eq!(
            top, blank_top,
            "unfiltered {view:?} should allocate no banner height"
        );
        assert!(visible_text(&output, |text| text.starts_with("已筛选 ")).is_none());
        assert!(visible_text(&output, |text| text == "报文").is_some());
        assert_eq!(visible_text(&output,|text|text=="3 帧").is_some(),view==MainView::Packets);
    }

    test_protocol_filter(&mut app, FilterPredicate::Protocol("TCP".into()));
    app.rebuild_filter();
    let jump_label = "查看报文 →";
    for view in [MainView::Packets, MainView::Diagnostics, MainView::Topology] {
        app.switch_main_view(&ctx, view);
        let (output, top) = render_focus_context_workspace(&mut app, &ctx, vec![]);
        assert!(top > blank_top);
        assert!(visible_text(&output, |text| text == "报文").is_some());
        assert!(visible_text(&output, |text| text.starts_with("报文 · ")).is_none());
        assert!(visible_text(&output, |text| text == "命中 2 / 3 帧").is_some());
        assert!(visible_text(&output, |text| text == "协议: TCP  ×").is_some());
        assert_eq!(
            visible_text(&output, |text| text == jump_label).is_some(),
            view == MainView::Topology
        );
    }
    let (output, _) = render_focus_context_workspace(&mut app, &ctx, vec![]);
    let jump = visible_text(&output, |text| text == jump_label)
        .unwrap()
        .center();
    for pressed in [true, false] {
        render_focus_context_workspace(
            &mut app,
            &ctx,
            timeline_pointer(jump, egui::PointerButton::Primary, pressed),
        );
    }
    assert_eq!(app.main_view, MainView::Packets);
    assert_eq!(app.filtered_page(0, 3), [0, 2]);
    app.apply_packet_filters(PacketFilterSet::default());
    assert_eq!(
        render_focus_context_workspace(&mut app, &ctx, vec![]).1,
        blank_top
    );
}

#[test]
fn timeline_focus_paints_over_total_traffic_and_hands_off_crosshair() {
    let ctx = timeline_test_context();
    let mut app = focus_context_test_app();
    let render = |app: &mut Analyzer, external, events| {
        let mut hover = None;
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    hover = app.timeline_with_hover(ui, false, external);
                });
            },
        );
        (output, hover)
    };
    let mesh_with = |output: &egui::FullOutput, color| {
        output.shapes.iter().position(|shape| {
        matches!(&shape.shape, egui::Shape::Mesh(mesh) if mesh.vertices.iter().any(|vertex| vertex.color == color))
    })
    };
    let slate = with_alpha(plot_ui::CONTEXT_SLATE, 92);
    let tcp = with_alpha(bucket_color(protocol_bucket("TCP")), 240);
    let udp = with_alpha(bucket_color(protocol_bucket("UDP")), 240);
    let (plain, hover) = render(&mut app, None, vec![]);
    let rect = main_timeline_rect(&plain);
    assert_eq!(hover, None);
    assert!(mesh_with(&plain, slate).is_none());
    assert!(mesh_with(&plain, tcp).is_some() && mesh_with(&plain, udp).is_some());

    test_protocol_filter(&mut app, FilterPredicate::Protocol("TCP".into()));
    let (focused, hover) = render(&mut app, Some(0.25), vec![]);
    assert_eq!(hover, None, "external hover must not be re-emitted");
    assert!(mesh_with(&focused, slate).unwrap() < mesh_with(&focused, tcp).unwrap());
    assert!(mesh_with(&focused, udp).is_none());
    let guide_x = |output: &egui::FullOutput| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::LineSegment { points, stroke }
                if stroke.color == with_alpha(theme::ACCENT, 88) =>
            {
                Some(points[0].x)
            }
            _ => None,
        })
    };
    assert!((guide_x(&focused).unwrap() - (rect.left() + 0.25 * rect.width())).abs() <= 1.0);
    let pointer = Pos2::new(rect.left() + 0.75 * rect.width(), rect.center().y);
    let (local, hover) = render(
        &mut app,
        Some(0.25),
        vec![egui::Event::PointerMoved(pointer)],
    );
    assert!((hover.unwrap() - 0.75).abs() < 1e-6);
    assert!(guide_x(&local).is_none());
    let (left, hover) = render(&mut app, None, vec![egui::Event::PointerGone]);
    assert_eq!(hover, None);
    assert!(guide_x(&left).is_none());

    app.rebuild_filter();
    let ctx = timeline_test_context();
    let render = |app: &mut Analyzer, events| render_focus_context_workspace(app, &ctx, events).0;
    let workspace = render(&mut app, vec![]);
    let chart = workspace
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
            _ => None,
        })
        .nth(1)
        .expect("L1 detail timeline");
    let spark = workspace
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Mesh(mesh)
                if shape.clip_rect.width() < chart.width() / 2.0
                    && mesh.vertices.iter().any(|vertex| vertex.color == slate) =>
            {
                Some(shape.clip_rect)
            }
            _ => None,
        })
        .expect("wide topology sparkline");
    let point = Pos2::new(chart.left() + 0.25 * chart.width(), chart.center().y);
    let from_timeline = render(&mut app, vec![egui::Event::PointerMoved(point)]);
    assert!(from_timeline.shapes.iter().any(|shape| {
        matches!(&shape.shape, egui::Shape::LineSegment { points, stroke }
            if stroke.color == with_alpha(theme::ACCENT_STRONG, 175)
                && (points[0].x - (spark.left() + 0.25 * spark.width())).abs() < 1.0)
    }));
    render(&mut app, vec![egui::Event::PointerMoved(spark.center())]);
    let from_topology = render(&mut app, vec![]);
    assert!((guide_x(&from_topology).unwrap() - chart.center().x).abs() <= 1.0);
}

fn focus_context_test_app() -> Analyzer {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "focus and context test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frames = (0..4)
        .map(|i| {
            let data = if i == 1 {
                synth_eth_ipv4_udp(50500, 88, b"unattributed")
            } else {
                synth_eth_ipv4_tcp(50500, 443, 0x10, 4096, &[])
            };
            let mut frame = attributed_test_frame(Observation {
                timestamp_ticks: Some(i),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            });
            if i == 1 {
                frame.attribution = None;
            }
            frame
        })
        .collect();
    session.append_live_evidenced(frames).unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.view = (0.0, 3.0);
    app.selection = Some((0.0, 3.0));
    app.rebuild_filter();
    app
}

fn render_focus_context_workspace(
    app: &mut Analyzer,
    ctx: &egui::Context,
    events: Vec<egui::Event>,
) -> (egui::FullOutput, f32) {
    let mut workspace_top = 0.0;
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 640.0))),
            events,
            ..Default::default()
        },
        |ctx| {
            app.sync_packets_view(ctx);
            app.show_workbench_timeline(ctx);
            app.show_workspace_navigation(ctx);
            workspace_top = ctx.available_rect().top();
            egui::CentralPanel::default().show(ctx, |ui| app.show_main_workspace(ui, false));
        },
    );
    (output, workspace_top)
}

#[test]
fn l7_quick_search_matches_real_tcp_and_udp_frames() {
    let frames = vec![
        synth_eth_ipv4_udp(51000, 53, &[0x12, 0x34, 0x01, 0x00]), // 0: DNS
        synth_eth_ipv4_udp(5353, 5353, &[0x00, 0x00, 0x00, 0x00]), // 1: mDNS
        synth_eth_ipv4_tcp(
            51001,
            443,
            0x18,
            4096,
            &[0x17, 0x03, 0x03, 0x00, 0x01, 0xaa],
        ), // 2: TLS
        synth_eth_ipv4_tcp(51002, 80, 0x18, 4096, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), // 3: HTTP :80
        synth_eth_ipv4_tcp(51003, 8080, 0x18, 4096, b"HTTP/1.1 200 OK\r\n\r\n"), // 4: HTTP :8080
        synth_eth_ipv4_udp(51004, 443, &[0xc0, 0x00, 0x00, 0x00, 0x01]),         // 5: QUIC
        synth_eth_ipv4_udp(68, 67, &[1, 1, 6, 0]),                               // 6: DHCP
    ];
    let obs: Vec<protocol_analyzer_core::Observation> = frames
        .into_iter()
        .enumerate()
        .map(|(i, data)| protocol_analyzer_core::Observation {
            timestamp_ticks: Some((i as u64 + 1) * 1_000_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        })
        .collect();
    let mut session = source::Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session.append_live(obs).unwrap();

    // Verify lazy field decode works seamlessly on summary-only live ingest!
    assert!(!session.fields(0).unwrap().is_empty());
    assert!(!session.fields(2).unwrap().is_empty());

    let mut app = test_app();
    app.load(session, String::new());
    app.selection = None;

    for (query, expected) in [
        ("dns", vec![0, 1]),
        ("tls", vec![2, 5]),
        ("https", vec![2, 5]),
        ("http", vec![3, 4]),
        ("quic", vec![5]),
        ("dhcp", vec![6]),
    ] {
        app.apply_packet_filters(parse_quick_search_filter(query));
        assert_eq!(
            app.filtered_page(0, 20),
            expected,
            "quick search `{query}` mismatch"
        );
    }
}

#[test]
fn row_summary_cache_emits_tcp_flags_severity_and_l7_badges() {
    use protocol_analyzer_core::l7::L7Protocol;
    let syn = synth_eth_ipv4_tcp(50000, 443, 0x02, 65535, &[]);
    let rst = synth_eth_ipv4_tcp(443, 50000, 0x04, 0, &[]);
    let zero_win = synth_eth_ipv4_tcp(443, 50000, 0x10, 0, &[]);
    let http_get = synth_eth_ipv4_tcp(
        50001,
        80,
        0x18,
        4096,
        b"GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    );
    let dns_nx = synth_eth_ipv4_udp(
        53,
        51234,
        &[
            0x00, 0x42, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'b', b'a',
            b'd', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00, 0x01,
        ],
    );

    let mut cache = RowSummaryCache::default();
    let e_syn = cache
        .get_or_insert(1, 0, || {
            compute_row_summary_entry(
                "TCP",
                "",
                Some(syn.len()),
                syn.len() as u32,
                Some(1),
                Some(&syn),
            )
        })
        .clone();
    assert_eq!(e_syn.smart_tag, "[SYN]");
    assert_eq!(e_syn.l7_badge, None);
    assert_eq!(e_syn.severity, packet_list::RowSeverity::Normal);

    let e_rst = cache
        .get_or_insert(1, 1, || {
            compute_row_summary_entry(
                "TCP",
                "",
                Some(rst.len()),
                rst.len() as u32,
                Some(1),
                Some(&rst),
            )
        })
        .clone();
    assert_eq!(e_rst.smart_tag, "[RST]");
    assert_eq!(e_rst.severity, packet_list::RowSeverity::Error);

    let e_zw = cache
        .get_or_insert(1, 2, || {
            compute_row_summary_entry(
                "TCP",
                "",
                Some(zero_win.len()),
                zero_win.len() as u32,
                Some(1),
                Some(&zero_win),
            )
        })
        .clone();
    assert_eq!(e_zw.smart_tag, "[零窗口]");
    assert_eq!(e_zw.severity, packet_list::RowSeverity::Warn);

    let e_http = cache
        .get_or_insert(1, 3, || {
            compute_row_summary_entry(
                "TCP",
                "",
                Some(http_get.len()),
                http_get.len() as u32,
                Some(1),
                Some(&http_get),
            )
        })
        .clone();
    assert_eq!(e_http.l7_badge, Some(L7Protocol::Http));
    assert!(e_http.smart_tag.contains("GET /v1/models"));
    assert_eq!(e_http.severity, packet_list::RowSeverity::Normal);

    let e_dns = cache
        .get_or_insert(1, 4, || {
            compute_row_summary_entry(
                "UDP",
                "",
                Some(dns_nx.len()),
                dns_nx.len() as u32,
                Some(1),
                Some(&dns_nx),
            )
        })
        .clone();
    assert_eq!(e_dns.l7_badge, Some(L7Protocol::Dns));
    assert!(e_dns.smart_tag.contains("NXDOMAIN"));
    assert_eq!(e_dns.severity, packet_list::RowSeverity::Error);

    let tcp = synth_eth_ipv4_tcp(50000, 88, 0x18, 4096, b"raw");
    let syn_ack = synth_eth_ipv4_tcp(50000, 88, 0x12, 4096, b"raw");
    let udp = synth_eth_ipv4_udp(50000, 88, b"raw");
    for (proto, raw, expected) in [
        ("TCP", tcp, "PSH, ACK · 载荷 3 B"),
        ("TCP", syn_ack, "[SYN, ACK] · 载荷 3 B"),
        ("UDP", udp, "载荷 3 B"),
    ] {
        let summary = compute_row_summary_entry(
            proto,
            "",
            Some(raw.len()),
            raw.len() as u32,
            Some(1),
            Some(&raw),
        );
        assert_eq!(summary.smart_tag, expected);
    }
    let mut short = vec![0x60u8];
    short.extend_from_slice(&[0x55u8; 24]);
    let raw = synth_eth_ipv4_udp(443, 51000, &short);
    let summary = compute_row_summary_entry(
        "UDP",
        "",
        Some(raw.len()),
        raw.len() as u32,
        Some(1),
        Some(&raw),
    );
    assert_eq!(summary.smart_tag, "疑似 QUIC · 短首部（无握手上下文）");
    use packet_list::RowSeverity::{Error, Normal, Warn};
    for (proto, info, expected) in [
        ("ICMP", "需要分片（Type 3 / Code 4）", Warn),
        ("ICMPv6", "超出时间（Type 3 / Code 0）", Warn),
        ("ICMPv6", "参数错误（Type 4 / Code 0）", Error),
        ("ICMP", "端口不可达（Type 3 / Code 3）", Error),
        ("ICMP", "Unreachable（Type 8 / Code 0）", Normal),
    ] {
        let summary = compute_row_summary_entry(proto, info, Some(64), 64, None, None);
        assert_eq!(summary.severity, expected, "{info}");
    }

    // Changing generation invalidates cached entries.
    let e_gen2 = cache
        .get_or_insert(2, 0, || {
            compute_row_summary_entry(
                "Malformed/partial",
                "truncated",
                Some(4),
                100,
                Some(1),
                None,
            )
        })
        .clone();
    assert_eq!(e_gen2.severity, packet_list::RowSeverity::Error);
    assert_eq!(cache.entries.len(), 1);
}

#[test]
fn remote_tail_packet_lists_and_command_palette_share_absolute_frame_numbers() {
    use egui::{Event, Key, Modifiers};

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let ctx = timeline_test_context();
    let mut app = test_app();
    app.workspace_remote = true;
    app.load_source(
        source::open(&path).unwrap(),
        String::new(),
        ViewedSource::Remote("live-tail".into()),
    );
    app.remote_base_offset = 195_000;
    app.selected = None;
    test_packet_page(&ctx, &mut app);

    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let list = render(&mut app, vec![]);
    assert!(visible_text(&list, |text| text == "#195001").is_some());
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new(("show-all-packets", app.session_generation)),
            true,
        );
    });
    let all = render(&mut app, vec![]);
    assert!(visible_text(&all, |text| text == "#195001").is_some());

    let key = |key, modifiers| Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };
    render(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
    assert!(app.command_palette.open);
    render(&mut app, vec![Event::Text("#195001".into())]);
    assert_eq!(app.command_palette.query, "#195001");
    render(&mut app, vec![key(Key::Enter, Modifiers::NONE)]);
    assert!(!app.command_palette.open);
    assert_eq!(app.selected, Some(0));
    assert_eq!(app.main_view, MainView::Packets);
    assert!(app.drawer_open);
}

#[test]
fn command_palette_jump_and_keyboard_velocity_shortcuts() {
    use egui::{Event, Key, Modifiers};
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.load(source::sample(), String::new());
    app.selection = None;
    let mut frame = eframe::Frame::_new_kittest();
    let key_event = |key: Key, modifiers: Modifiers| Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };
    let mut step = |app: &mut Analyzer, events: Vec<Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1100.0, 720.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };

    // Warm up
    step(&mut app, vec![]);
    let full_view = app.view;

    // 1. Cmd+K opens palette -> "#3" + Enter jumps to frame index 2
    step(&mut app, vec![key_event(Key::K, Modifiers::COMMAND)]);
    assert!(app.command_palette.open);
    app.command_palette.query = "#3".into();
    step(&mut app, vec![key_event(Key::Enter, Modifiers::NONE)]);
    assert!(!app.command_palette.open);
    assert_eq!(app.selected, Some(2));
    assert!(app.drawer_open);
    assert!(app.jump_flash_target.is_some_and(|(idx, _)| idx == 2));
    assert!(workbench_integration::packets(&ctx, app.session_generation));

    // 2. `g` opens palette prefilled with "#" and Esc closes it
    step(&mut app, vec![key_event(Key::G, Modifiers::NONE)]);
    assert!(app.command_palette.open);
    assert_eq!(app.command_palette.query, "#");
    step(&mut app, vec![key_event(Key::Escape, Modifiers::NONE)]);
    assert!(!app.command_palette.open);

    // 3. `i` toggles inspector drawer
    assert!(app.drawer_open);
    step(&mut app, vec![key_event(Key::I, Modifiers::NONE)]);
    assert!(!app.drawer_open);
    step(&mut app, vec![key_event(Key::I, Modifiers::NONE)]);
    assert!(app.drawer_open);

    // 4. `x` toggles global RAW_BYTES_DRAWER_ID_KEY
    let raw_id = egui::Id::new(inspector_ui::RAW_BYTES_DRAWER_ID_KEY);
    let before_raw = ctx.data(|d| d.get_temp::<bool>(raw_id)).unwrap_or(false);
    step(&mut app, vec![key_event(Key::X, Modifiers::NONE)]);
    let after_raw = ctx.data(|d| d.get_temp::<bool>(raw_id)).unwrap_or(false);
    assert_ne!(before_raw, after_raw);

    // 5. `/` focuses packet quick search and switches to packets pane
    app.main_view = MainView::Topology;
    step(&mut app, vec![key_event(Key::Slash, Modifiers::NONE)]);
    assert!(workbench_integration::packets(&ctx, app.session_generation));
    assert!(app.packet_quick_search_focus);
    app.packet_quick_search_focus = false;

    // 6. `0` resets zoomed timeline to full span
    app.view = (full_view.0 + 0.5, full_view.0 + 1.5);
    step(&mut app, vec![key_event(Key::Num0, Modifiers::NONE)]);
    assert!((app.view.0 - full_view.0).abs() < 1e-6);
    assert!((app.view.1 - full_view.1).abs() < 1e-6);

    // 7. `j` / `k` step selection and set pending_scroll_to_selected
    let sel_before = app.selected;
    assert!(app.step_packet_selection(&egui::Context::default(), 1));
    assert_ne!(app.selected, sel_before);
    assert_eq!(app.pending_scroll_to_selected, app.selected);

    // 8. `l` toggles follow_live in live mode
    let mut live_session = source::Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let sample_raw = app.session.raw(0).unwrap();
    live_session
        .append_live(vec![protocol_analyzer_core::Observation {
            timestamp_ticks: Some(1_000_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: sample_raw.len() as u32,
            data: sample_raw,
        }])
        .unwrap();
    app.load(live_session, String::new());
    app.begin_live_follow(10.0, 30.0);
    assert!(app.follow_live);
    step(&mut app, vec![key_event(Key::L, Modifiers::NONE)]);
    assert!(!app.follow_live);
    step(&mut app, vec![key_event(Key::L, Modifiers::NONE)]);
    assert!(app.follow_live);
}

#[test]
fn magnetic_live_edge_reengages_preserving_detail_span_and_pushing_toast() {
    let mut app = test_app();
    app.remote_appending = true;
    let start = Instant::now();
    let detail_span = 5.0;
    app.begin_live_follow(detail_span, 20.0);
    app.publish_live_frame_at(Some(40.0), true, start);
    assert!(app.follow_live);

    // Pan left out of live follow
    assert!(app.apply_detail_gesture_in(DetailGesture::Pan { fraction: -0.3 }, 0.0, 40.0));
    assert!(!app.follow_live);
    assert!(!app.magnetic_live_ready);

    // 1. Drag right into the live edge -> magnetic_live_ready lights up; release re-engages!
    let owner = egui::Id::new("test-magnetic-drag");
    app.apply_detail_gesture_in(
        DetailGesture::Drag {
            owner,
            start_x: Some(300.0),
            x: Some(100.0),
            width: 400.0,
            released: false,
        },
        0.0,
        40.0,
    );
    assert!(app.magnetic_live_ready);
    assert!(!app.follow_live);
    app.apply_detail_gesture_in(
        DetailGesture::Drag {
            owner,
            start_x: None,
            x: Some(100.0),
            width: 400.0,
            released: true,
        },
        0.0,
        40.0,
    );
    assert!(app.follow_live);
    assert!(!app.magnetic_live_ready);
    assert!(((app.view.1 - app.view.0) - detail_span).abs() < 1e-6);
    assert_eq!(
        app.pending_toast.take(),
        Some((theme::ToastKind::Info, "已恢复实时跟随".to_owned()))
    );

    // 2. Rightward trackpad pan overscroll >= 0.08 * span at live edge also re-engages!
    app.publish_live_frame_at(Some(40.0), true, start);
    assert!(app.apply_detail_gesture_in(DetailGesture::Pan { fraction: -0.2 }, 0.0, 40.0));
    assert!(!app.follow_live);
    assert!(app.apply_detail_gesture_in(DetailGesture::Pan { fraction: 0.3 }, 0.0, 40.0));
    assert!(app.follow_live);
    assert!(((app.view.1 - app.view.0) - detail_span).abs() < 1e-6);
    assert_eq!(
        app.pending_toast.take(),
        Some((theme::ToastKind::Info, "已恢复实时跟随".to_owned()))
    );
}

impl Analyzer {
    pub(super) fn demo_for_test(cc:&eframe::CreationContext<'_>)->Self {
        let mut app=Self::new(cc);
        app.load_source(source::sample(),"演示流量".to_owned(),ViewedSource::Example("演示流量"));
        app
    }
}

#[test]
fn fresh_workbench_never_creates_traffic_before_explicit_input(){
    let app=Analyzer::new(&eframe::CreationContext::_new_kittest(egui::Context::default()));
    assert!(matches!(app.viewed_source,ViewedSource::Ready));
    assert!(!app.is_demo_source()&&!app.capture_busy()&&!app.unsaved);
    assert!(app.session.packets.is_empty());
    assert!(app.selected.is_none());
    assert_eq!(app.view,(0.,30.));
}

#[test]
fn hover_freezes_resident_live_list_without_pushing_past_rows_and_resumes_on_leave() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "hover-live".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 88, b"ping");
    let observe = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session.append_live((1..=5).map(observe).collect()).unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    app.rebuild_filter();
    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    render(&mut app, vec![]);
    let center = app.live_list_motion.list_rect.unwrap().center();
    // Move pointer over the list: enters hover-freeze with zero idle pill clutter.
    let hovered = render(&mut app, vec![egui::Event::PointerMoved(center)]);
    assert!(app.live_list_motion.is_detached());
    assert!(app.live_list_motion.hover_frozen);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(5));
    assert!(visible_text(&hovered, |t| t.starts_with("悬停已定格")).is_none());

    // Append 200 new packets while hovered: past rows stay fixed at 0px shift; pill shows +200.
    app.session
        .append_live((6..=205).map(observe).collect())
        .unwrap();
    app.rebuild_filter();
    let frozen = render(&mut app, vec![egui::Event::PointerMoved(center)]);
    assert!(app.live_list_motion.is_detached());
    assert!(app.live_list_motion.hover_frozen);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(5));
    assert_eq!(app.live_list_motion.last_scroll_offset, 0.0);
    assert!(visible_text(&frozen, |t| t == "#5").is_some());
    assert!(visible_text(&frozen, |t| t == "#6").is_none());
    assert!(visible_text(&frozen, |t| t == "悬停已定格 · 新到 +200 条").is_some());

    // Upward wheel at top reveals bounded future rows up to FUTURE_BUFFER_LIMIT (128).
    for _ in 0..20 {
        render(
            &mut app,
            vec![
                egui::Event::PointerMoved(center),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, 20.0 * packet_list::ROW_HEIGHT),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        render(&mut app, vec![egui::Event::PointerMoved(center)]);
    }
    assert_eq!(app.live_list_motion.future_revealed, FUTURE_BUFFER_LIMIT);
    assert_eq!(
        app.live_list_motion.resident_ceiling_len,
        Some(5 + FUTURE_BUFFER_LIMIT)
    );
    assert!(app.live_list_motion.hover_frozen);

    // Leaving list_rect smoothly resumes LiveFollowing and shows latest packet #205.
    let resumed = render(&mut app, vec![egui::Event::PointerGone]);
    assert!(!app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);
    assert!(app.live_list_motion.resident_ceiling_len.is_none());
    assert_eq!(app.live_list_motion.future_revealed, 0);
    assert!(visible_text(&resumed, |t| t == "#205").is_some());
    assert!(visible_text(&resumed, |t| t.starts_with("悬停已定格")).is_none());
}

#[test]
fn bidirectional_wheel_anchor_preserves_zero_jump_and_snaps_back_to_live_at_top() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "anchor-scroll".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 88, b"data");
    let observe = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session.append_live((1..=60).map(observe).collect()).unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    app.rebuild_filter();
    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 420.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    render(&mut app, vec![]);
    let center = app.live_list_motion.list_rect.unwrap().center();
    // Scroll down into history -> promotes out of hover-freeze into scrolled-history Detached.
    let detached_out = render(
        &mut app,
        vec![
            egui::Event::PointerMoved(center),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -5.0 * packet_list::ROW_HEIGHT),
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    let _ = detached_out;
    // Settle egui's smooth wheel animation so offset_before has no in-flight momentum.
    let mut out_before = render(&mut app, vec![egui::Event::PointerMoved(center)]);
    for _ in 0..20 {
        let prev = app.live_list_motion.last_scroll_offset;
        out_before = render(&mut app, vec![egui::Event::PointerMoved(center)]);
        if (app.live_list_motion.last_scroll_offset - prev).abs() < 1e-3 {
            break;
        }
    }
    let LiveListMode::Detached {
        anchor_packet_id,
        anchor_sub_row_px,
        manual_pause,
        ..
    } = app.live_list_motion.mode
    else {
        panic!("expected Detached mode after scrolling down");
    };
    assert!(!manual_pause);
    assert!(!app.live_list_motion.hover_frozen);
    let offset_before = app.live_list_motion.last_scroll_offset;
    assert!(visible_text(&out_before, |t| t.starts_with("已脱离最新 · 距最新 +")).is_some());

    // Append 3 new packets: resident ceiling keeps scroll_y and past rows at exact 0px shift.
    app.session
        .append_live(vec![observe(61), observe(62), observe(63)])
        .unwrap();
    app.rebuild_filter();
    render(&mut app, vec![egui::Event::PointerMoved(center)]);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(60));
    assert!((app.live_list_motion.last_scroll_offset - offset_before).abs() < 0.5);
    assert!(matches!(
        app.live_list_motion.mode,
        LiveListMode::Detached {
            anchor_packet_id: id,
            anchor_sub_row_px: sub,
            ..
        } if id == anchor_packet_id && (sub - anchor_sub_row_px).abs() < 0.5
    ));

    // Scroll back up to the top: reveals the 3 newer packets while keeping hover-freeze while
    // pointer stays inside list_rect, then seamlessly resumes LiveFollowing once pointer leaves.
    for _ in 0..4 {
        render(
            &mut app,
            vec![
                egui::Event::PointerMoved(center),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, 20.0 * packet_list::ROW_HEIGHT),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        render(&mut app, vec![egui::Event::PointerMoved(center)]);
    }
    assert!(app.live_list_motion.is_detached());
    assert!(app.live_list_motion.hover_frozen);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(63));
    assert!(app.live_list_motion.last_scroll_offset <= 2.0);

    render(&mut app, vec![egui::Event::PointerGone]);
    assert!(!app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);
    assert!(app.live_list_motion.last_scroll_offset <= 2.0);
}

#[test]
fn return_to_latest_clears_selection_and_manual_pause_and_rebuilds_filter() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "return-latest".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 88, b"abc");
    let observe = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session.append_live((1..=20).map(observe).collect()).unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    app.selection = Some((2.0, 5.0));
    app.focused_selection = app.selection;
    app.follow_live = false;
    app.live_list_motion.manual_pause = true;
    app.rebuild_filter();
    let selected_count = app.filtered_len();
    assert!(selected_count < 20);

    app.return_to_latest();
    assert!(app.follow_live);
    assert!(app.selection.is_none());
    assert!(app.focused_selection.is_none());
    assert!(!app.live_list_motion.manual_pause);
    assert!(!app.live_list_motion.is_detached());
    assert_eq!(app.filtered_len(), 20);
}

#[test]
fn live_min_span_clamps_live_follow_and_view_span_to_two_seconds() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "live-min-span".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let raw = source::sample().raw(0).unwrap();
    let obs = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: raw.len() as u32,
        data: raw.clone(),
    };
    session.append_live(vec![obs(1), obs(41)]).unwrap();
    app.load(session, String::new());

    app.begin_live_follow(0.25, 1.0);
    assert!(app.follow_live);
    assert!(((app.view.1 - app.view.0) - navigation::LIVE_MIN_SPAN).abs() < 1e-9);

    app.set_view_span(0.1, ZoomAnchor::CenterOrLive);
    assert!(app.follow_live);
    assert!(((app.view.1 - app.view.0) - navigation::LIVE_MIN_SPAN).abs() < 1e-9);

    app.follow_live = false;
    app.view = (10.0, 10.2);
    app.return_to_latest();
    assert!(app.follow_live);
    assert!(((app.view.1 - app.view.0) - navigation::LIVE_MIN_SPAN).abs() < 1e-9);
}

#[test]
fn live_tail_smart_tag_and_summary_clean_all_protocols_without_duplicate_ips() {
    // 1. LiveTailRow TCP pure ACK -> "[ACK]", no duplicate IP or port
    let ack_raw = synth_eth_ipv4_tcp(54321, 443, 0x10, 4096, &[]);
    let obs = protocol_analyzer_core::Observation {
        timestamp_ticks: Some(10),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: ack_raw.len() as u32,
        data: ack_raw.clone(),
    };
    let tail = crate::live_tail::extract_live_tail_row(1, &obs).unwrap();
    assert_eq!(tail.smart_tag.as_deref(), Some("[ACK]"));
    let hint = live_tail_hint(&tail, 0.0);
    assert_eq!(hint.smart_tag, Some("[ACK]"));

    // 2. compute_row_summary_entry with raw matches LiveTailRow
    let ack_entry = compute_row_summary_entry(
        "TCP",
        "10.0.0.1 → 10.0.0.2 · TCP 54321 → 443",
        Some(ack_raw.len()),
        ack_raw.len() as u32,
        Some(1),
        Some(&ack_raw),
    );
    assert_eq!(ack_entry.smart_tag, "[ACK]");

    let empty_udp = synth_eth_ipv4_udp(50000, 9999, &[]);
    let udp_entry = compute_row_summary_entry(
        "UDP",
        "10.0.0.1 → 10.0.0.2 · UDP 50000 → 9999",
        Some(empty_udp.len()),
        empty_udp.len() as u32,
        Some(1),
        Some(&empty_udp),
    );
    assert_eq!(udp_entry.smart_tag, "空数据报");

    // 3. compute_row_summary_entry without raw strips IP/port boilerplate and cleans ICMP/ARP
    let no_raw_tcp = compute_row_summary_entry(
        "TCP",
        "10.0.0.1 → 10.0.0.2 · TCP 54321 → 443",
        Some(64),
        64,
        None,
        None,
    );
    assert_eq!(no_raw_tcp.smart_tag, "TCP 报文 · 64 B");
    assert!(!no_raw_tcp.smart_tag.contains("10.0.0."));
    assert!(no_raw_tcp.suppress_raw_fallback);

    let no_raw_udp_dns = compute_row_summary_entry(
        "UDP",
        "10.0.0.1 → 10.0.0.2 · UDP 54321 → 53",
        Some(78),
        78,
        None,
        None,
    );
    assert_eq!(no_raw_udp_dns.smart_tag, "DNS 数据报 · 78 B");
    assert!(!no_raw_udp_dns.smart_tag.contains("10.0.0."));

    let icmp_entry = compute_row_summary_entry(
        "ICMP",
        "10.0.0.1 → 10.0.0.2 · 回显请求（Type 8 / Code 0）",
        Some(64),
        64,
        None,
        None,
    );
    assert_eq!(icmp_entry.smart_tag, "回显请求（Type 8 / Code 0）");
    assert!(!icmp_entry.smart_tag.contains("10.0.0.1"));

    let arp_entry = compute_row_summary_entry(
        "ARP",
        "ARP request (1) · 10.0.0.1 (aa:bb:cc:dd:ee:ff) → 10.0.0.2 (00:00:00:00:00:00)",
        Some(42),
        42,
        None,
        None,
    );
    assert_eq!(arp_entry.smart_tag, "地址解析请求");
    assert!(!arp_entry.smart_tag.contains("10.0.0."));
}

#[test]
fn track_scope_click_toggles_overall_and_escape_or_clear_all_exits() {
    use egui::{Event, Key, Modifiers};

    let ctx = timeline_test_context();
    let mut app = focus_context_test_app();
    app.initial_placement_pending = false;
    app.selection = None;
    let target = TrackScope::App(None);

    // Clicking an inactive track activates it; clicking the active track toggles back to Overall.
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            app.apply_lane_action(
                ui,
                (0.0, 5.0),
                Some(TrackAction {
                    gesture: None,
                    scope: target.clone(),
                    clicked: true,
                    frame: None,
                    paged_hit: None,
                    drag_start: None,
                    drag_time: None,
                    drag_finished: false,
                    menu_action: None,
                }),
            );
            assert_eq!(app.track_scope, target);

            app.apply_lane_action(
                ui,
                (0.0, 5.0),
                Some(TrackAction {
                    gesture: None,
                    scope: target.clone(),
                    clicked: true,
                    frame: None,
                    paged_hit: None,
                    drag_start: None,
                    drag_time: None,
                    drag_finished: false,
                    menu_action: None,
                }),
            );
            assert_eq!(app.track_scope, TrackScope::Overall);

            // Dragging on the active track keeps the track scope intact for time selection.
            app.set_scope(target.clone());
            app.apply_lane_action(
                ui,
                (0.0, 5.0),
                Some(TrackAction {
                    gesture: None,
                    scope: target.clone(),
                    clicked: false,
                    frame: None,
                    paged_hit: None,
                    drag_start: Some(0.5),
                    drag_time: Some(1.5),
                    drag_finished: true,
                    menu_action: None,
                }),
            );
            assert_eq!(app.track_scope, target);
            assert!(app.selection.is_some());
        });
    });

    // Command::ClearAllFilters clears selection, filters, AND track_scope.
    app.packet_quick_search = "udp".into();
    app.execute_palette_command(&ctx, command_palette::Command::ClearAllFilters);
    assert_eq!(app.track_scope, TrackScope::Overall);
    assert!(app.selection.is_none());
    assert!(app.packet_quick_search.is_empty());

    // Pressing Esc when no overlays/selection/filters remain exits track_scope to Overall.
    app.set_scope(target.clone());
    assert_eq!(app.track_scope, target);
    let mut frame = eframe::Frame::_new_kittest();
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 800.0))),
            events: vec![Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert_eq!(app.track_scope, TrackScope::Overall);
}

#[test]
fn resident_detached_browsing_catches_up_past_future_limit_via_wheel_and_scrollbar_thumb() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "detached-catchup".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 88, b"catchup");
    let observe = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session.append_live((1..=60).map(observe).collect()).unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    app.rebuild_filter();

    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 420.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };

    render(&mut app, vec![]);
    let center = app.live_list_motion.list_rect.unwrap().center();

    // Scroll down into history so detached browsing is active with hover_frozen == false.
    render(
        &mut app,
        vec![
            egui::Event::PointerMoved(center),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -6.0 * packet_list::ROW_HEIGHT),
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    for _ in 0..20 {
        let prev = app.live_list_motion.last_scroll_offset;
        render(&mut app, vec![egui::Event::PointerMoved(center)]);
        if (app.live_list_motion.last_scroll_offset - prev).abs() < 1e-3 {
            break;
        }
    }
    assert!(app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);
    assert!(!app.live_list_motion.manual_pause);

    // Append 200 new packets (> FUTURE_BUFFER_LIMIT = 128) while browsing history.
    app.session
        .append_live((61..=260).map(observe).collect())
        .unwrap();
    app.rebuild_filter();
    render(&mut app, vec![egui::Event::PointerMoved(center)]);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(60));

    // Part A: Upward wheel catches up past FUTURE_BUFFER_LIMIT (128) all the way to 260.
    for _ in 0..30 {
        render(
            &mut app,
            vec![
                egui::Event::PointerMoved(center),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, 32.0 * packet_list::ROW_HEIGHT),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        render(&mut app, vec![egui::Event::PointerMoved(center)]);
        if app.live_list_motion.hover_frozen {
            break;
        }
    }
    assert!(app.live_list_motion.is_detached());
    assert!(app.live_list_motion.hover_frozen);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(260));
    assert!(app.live_list_motion.last_scroll_offset <= 2.0);
    render(&mut app, vec![egui::Event::PointerGone]);
    assert!(!app.live_list_motion.is_detached());
    // Let egui's residual smooth-scroll momentum from Part A settle before Part B scrolls down.
    for _ in 0..40 {
        render(&mut app, vec![egui::Event::PointerGone]);
    }

    // Part B: Scroll down into history again, append 160 packets, and drag scrollbar thumb
    // to top (offset == 0.0, wheel == 0.0) without hovering the list -> catches up & resumes.
    render(
        &mut app,
        vec![
            egui::Event::PointerMoved(center),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -6.0 * packet_list::ROW_HEIGHT),
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    for _ in 0..20 {
        let prev = app.live_list_motion.last_scroll_offset;
        render(&mut app, vec![egui::Event::PointerMoved(center)]);
        if (app.live_list_motion.last_scroll_offset - prev).abs() < 1e-3 {
            break;
        }
    }
    render(&mut app, vec![egui::Event::PointerGone]);
    assert!(app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);

    app.session
        .append_live((261..=420).map(observe).collect())
        .unwrap();
    app.rebuild_filter();
    render(&mut app, vec![egui::Event::PointerGone]);
    assert_eq!(app.live_list_motion.resident_ceiling_len, Some(260));

    let live_scroll_id = ctx.data(|data| {
        data.get_temp::<(bool, egui::Id)>(egui::Id::new("test-packet-list-scroll-id"))
            .filter(|(replay, _)| !replay)
            .map(|(_, id)| id)
            .expect("live packet-list ScrollArea id")
    });
    for _ in 0..10 {
        if !app.live_list_motion.is_detached() {
            break;
        }
        let mut state = egui::scroll_area::State::load(&ctx, live_scroll_id).unwrap_or_default();
        state.offset.y = 0.0;
        state.store(&ctx, live_scroll_id);
        render(&mut app, vec![egui::Event::PointerGone]);
        if app.live_list_motion.is_detached() {
            render(&mut app, vec![egui::Event::PointerGone]);
        }
    }
    assert!(!app.live_list_motion.is_detached());
    assert!(app.live_list_motion.resident_ceiling_len.is_none());
    assert!(app.live_list_motion.last_scroll_offset <= 2.0);

    // Part C: hover_frozen and manual_pause remain strictly bounded by FUTURE_BUFFER_LIMIT.
    let mut motion = LiveListMotionState::default();
    motion.enter_detached(10, 0.0, false, 10);
    motion.hover_frozen = true;
    motion.future_revealed = FUTURE_BUFFER_LIMIT;
    assert_eq!(
        motion.plan_future_reveal(0, 100.0, 0.0, None, 200, 16),
        (0, true)
    );
    motion.hover_frozen = false;
    motion.mode = LiveListMode::Detached {
        anchor_packet_id: 10,
        anchor_sub_row_px: 0.0,
        manual_pause: true,
        detached_top_id: 10,
    };
    motion.future_revealed = 0;
    assert_eq!(
        motion.plan_future_reveal(0, 100.0, 0.0, None, 200, 16),
        (0, true)
    );
    motion.mode = LiveListMode::Detached {
        anchor_packet_id: 10,
        anchor_sub_row_px: 0.0,
        manual_pause: false,
        detached_top_id: 10,
    };
    motion.future_revealed = FUTURE_BUFFER_LIMIT;
    assert_eq!(
        motion.plan_future_reveal(0, 0.0, 0.0, None, 200, 16),
        (64, false)
    );
}

#[test]
fn rebuild_filter_clears_manual_pause_hover_frozen_and_scroll_state() {
    let mut app = test_app();
    app.selection = None;
    app.rebuild_filter();

    app.live_list_motion.enter_detached(5, 4.0, true, 9);
    app.live_list_motion.manual_pause = true;
    app.live_list_motion.hover_frozen = true;
    app.live_list_motion.resident_ceiling_len = Some(10);
    app.live_list_motion.future_revealed = 25;
    app.live_list_motion.transient_hold = Some(9);
    app.live_list_motion.last_scroll_offset = 120.0;
    app.live_list_motion.reset_scroll_to_top = false;

    app.packet_quick_search = "tcp".into();
    app.rebuild_filter();

    assert!(!app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.manual_pause);
    assert!(!app.live_list_motion.hover_frozen);
    assert!(app.live_list_motion.resident_ceiling_len.is_none());
    assert_eq!(app.live_list_motion.future_revealed, 0);
    assert!(app.live_list_motion.transient_hold.is_none());
    assert_eq!(app.live_list_motion.last_scroll_offset, 0.0);
    assert!(app.live_list_motion.reset_scroll_to_top);
}

#[test]
fn command_palette_follow_stream_and_filter_flow_work_from_detail_snapshot_without_resident_packets()
{
    let ctx = timeline_test_context();
    let mut app = Analyzer::new_dormant();
    assert!(app.session.packets.is_empty());

    let raw = synth_eth_ipv4_tcp(54321, 443, 0x18, 4096, b"GET / HTTP/1.1\r\n\r\n");
    let layers = protocol_analyzer_core::inspect_frame_layers(1, &raw, &[]);
    app.selected = Some(7);
    app.main_view = MainView::Diagnostics;
    app.detail_snapshot = Some(DetailSnapshot {
        generation: app.session_generation,
        index: 7,
        protocol: "TCP".into(),
        original_len: raw.len() as u32,
        section: 0,
        relative_time: 1.0,
        timestamp_ns: Ok(Some(1_000_000_000)),
        linktype: Some(1),
        source: "10.0.0.1:54321".into(),
        destination: "10.0.0.2:443".into(),
        fields: Ok(Vec::new()),
        layers,
        l7: None,
        attribution: None,
        direction: None,
        raw: Ok(raw),
    });

    assert!(app.can_follow_stream());
    app.execute_palette_command(&ctx, command_palette::Command::FilterFlow);
    assert_eq!(app.main_view, MainView::Packets);
    let flow = app
        .packet_filters
        .required_transport_flow()
        .expect("FilterFlow should build an exact TransportFlowKey from detail_snapshot");
    assert_eq!(flow.protocol, protocol_analyzer_core::TransportProtocol::Tcp);
    assert_eq!(
        workbench_integration::active_condition_count(&ctx, app.session_generation),
        1
    );

    // Fallback when raw bytes are unavailable still filters bidirectional endpoints.
    app.packet_filters = PacketFilterSet::default();
    if let Some(detail) = app.detail_snapshot.as_mut() {
        detail.layers.clear();
        detail.raw = Err("raw unavailable".into());
    }
    assert!(app.can_follow_stream());
    app.execute_palette_command(&ctx, command_palette::Command::FilterFlow);
    assert!(!app.packet_filters.is_empty());

    // Non-stream protocol without transport layer disables can_follow_stream.
    if let Some(detail) = app.detail_snapshot.as_mut() {
        detail.protocol = "ARP".into();
    }
    assert!(!app.can_follow_stream());
}

#[test]
fn summary_hover_lock_pins_row_order_while_updating_counts_and_restores_on_leave() {
    let mut lock = SummaryHoverLock::default();
    let mode = inspector_ui::AnalysisMode::Connections;
    let rect = Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(300.0, 200.0));
    let inside = Some(Pos2::new(60.0, 40.0));
    let outside = Some(Pos2::new(400.0, 40.0));

    let initial = vec![("10.0.0.1", 1000_u64), ("10.0.0.2", 500_u64)];
    // Static view never locks even while hovering.
    lock.sync_scope(1, mode);
    lock.record_rect(rect);
    let (locked, order) = lock.update_for_rows(1, mode, false, inside, &initial, |r| r.0);
    assert!(!locked);
    assert_eq!(order, vec![0, 1]);

    // Live capture: hovering inside rect pins the row order.
    let (locked, order) = lock.update_for_rows(1, mode, true, inside, &initial, |r| r.0);
    assert!(locked);
    assert_eq!(order, vec![0, 1]);

    // Live update changes true sorted order and adds a third endpoint: pinned order stays
    // stable while counts update in-place and new keys append at the bottom.
    let updated = vec![
        ("10.0.0.2", 5000_u64),
        ("10.0.0.1", 1200_u64),
        ("10.0.0.3", 100_u64),
    ];
    let (locked, order) = lock.update_for_rows(1, mode, true, inside, &updated, |r| r.0);
    assert!(locked);
    assert_eq!(order, vec![1, 0, 2]);
    let rendered: Vec<(&str, u64)> = order.iter().map(|&i| updated[i]).collect();
    assert_eq!(
        rendered,
        vec![("10.0.0.1", 1200), ("10.0.0.2", 5000), ("10.0.0.3", 100)]
    );

    // Leaving rect immediately restores true sorted order.
    let (locked, order) = lock.update_for_rows(1, mode, true, outside, &updated, |r| r.0);
    assert!(!locked);
    assert_eq!(order, vec![0, 1, 2]);
    let restored: Vec<(&str, u64)> = order.iter().map(|&i| updated[i]).collect();
    assert_eq!(
        restored,
        vec![("10.0.0.2", 5000), ("10.0.0.1", 1200), ("10.0.0.3", 100)]
    );
}

#[test]
fn packet_list_top_deadzone_prevents_hover_freeze_and_post_click_guard_holds_until_exit() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "hover-deadzone".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 88, b"ping");
    let observe = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session.append_live((1..=5).map(observe).collect()).unwrap();
    app.load(session, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    app.rebuild_filter();

    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1180.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };

    render(&mut app, vec![]);
    let pane_rect = app.live_list_motion.list_rect.unwrap();

    // Hovering inside the top 52pt dead-zone never newly triggers hover-freeze.
    for dy in [4.0, 26.0, 48.0] {
        let pos = Pos2::new(pane_rect.center().x, pane_rect.top() + dy);
        render(&mut app, vec![egui::Event::PointerMoved(pos)]);
        assert!(
            !app.live_list_motion.is_detached(),
            "top dead-zone dy={dy} should not detach"
        );
        assert!(
            !app.live_list_motion.hover_frozen,
            "top dead-zone dy={dy} should not hover-freeze"
        );
    }

    // Hovering below the dead-zone enters hover-freeze.
    let center = pane_rect.center();
    render(&mut app, vec![egui::Event::PointerMoved(center)]);
    assert!(app.live_list_motion.is_detached());
    assert!(app.live_list_motion.hover_frozen);

    // Append new packets so the floating "回到最新" pill appears, then click it.
    app.session
        .append_live((6..=15).map(observe).collect())
        .unwrap();
    app.rebuild_filter();
    let frozen = render(&mut app, vec![egui::Event::PointerMoved(center)]);
    let pill_btn = visible_text(&frozen, |t| t == "回到最新")
        .expect("resume pill button")
        .center();
    render(
        &mut app,
        timeline_pointer(pill_btn, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(pill_btn, egui::PointerButton::Primary, false),
    );
    assert!(!app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);
    assert!(app.live_list_motion.hover_resume_guard_pos.is_some());

    // Sweeping upward (+16pt) and far sideways (+120px) stays guarded until exiting pane_rect.
    let sweep_up = Pos2::new(pill_btn.x, pane_rect.top() + 16.0);
    render(&mut app, vec![egui::Event::PointerMoved(sweep_up)]);
    assert!(!app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);

    let sweep_sideways = Pos2::new(
        (pill_btn.x + 120.0).min(pane_rect.right() - 20.0),
        pane_rect.center().y,
    );
    render(&mut app, vec![egui::Event::PointerMoved(sweep_sideways)]);
    assert!(!app.live_list_motion.is_detached());
    assert!(!app.live_list_motion.hover_frozen);

    // Leaving pane_rect clears the guard and re-arms hover-freeze on re-entry.
    render(&mut app, vec![egui::Event::PointerGone]);
    assert!(app.live_list_motion.hover_resume_guard_pos.is_none());
    render(&mut app, vec![egui::Event::PointerMoved(center)]);
    assert!(app.live_list_motion.is_detached());
    assert!(app.live_list_motion.hover_frozen);
}

#[test]
fn bookmark_button_left_click_marks_immediately_and_right_click_opens_menu() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "bookmark-click".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 443, b"mark");
    let observe = |sec: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(sec),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(1_700_000_000),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    session.append_live(vec![observe(1), observe(6)]).unwrap();
    app.load(session, String::new());
    app.markers_ns.clear();
    assert!(app.can_add_bookmark());

    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(640.0, 420.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal(|ui| app.bookmarks_menu(ui));
                });
            },
        )
    };

    let initial = render(&mut app, vec![]);
    assert_eq!(app.markers_ns.len(), 0);
    let btn = visible_text(&initial, |t| t == "标记")
        .expect("bookmark button")
        .center();

    // Left-click immediately inserts a bookmark without opening the context menu.
    render(
        &mut app,
        timeline_pointer(btn, egui::PointerButton::Primary, true),
    );
    let after_left = render(
        &mut app,
        timeline_pointer(btn, egui::PointerButton::Primary, false),
    );
    assert_eq!(app.markers_ns.len(), 1);
    assert!(!ctx.is_context_menu_open());
    assert!(visible_text(&after_left, |t| t == "清空").is_none());

    // Right-click opens the bookmark management menu listing "清空" and "#1".
    let updated = render(&mut app, vec![]);
    let btn = visible_text(&updated, |t| t == "标记 (1)")
        .expect("updated bookmark button")
        .center();
    render(
        &mut app,
        timeline_pointer(btn, egui::PointerButton::Secondary, true),
    );
    render(
        &mut app,
        timeline_pointer(btn, egui::PointerButton::Secondary, false),
    );
    let menu = render(&mut app, vec![]);
    assert!(ctx.is_context_menu_open());
    assert_eq!(app.markers_ns.len(), 1);
    assert!(
        visible_text(&menu, |t| t == "清空").is_some(),
        "expected 清空 action in bookmark management menu"
    );
    assert!(
        visible_text(&menu, |t| t.starts_with("#1")).is_some(),
        "expected #1 entry in bookmark management menu"
    );
}

#[test]
fn energy_cadence_paces_passive_live_clock_and_pauses_when_obscured() {
    let ctx = egui::Context::default();
    let run_with_viewport = |vp: egui::ViewportInfo, focused: bool| {
        let mut raw = egui::RawInput {
            focused,
            ..Default::default()
        };
        raw.viewports.insert(egui::ViewportId::ROOT, vp);
        let mut obscured = false;
        let mut unfocused = false;
        let _ = ctx.run(raw, |ctx| {
            obscured = Analyzer::window_obscured(ctx);
            unfocused = Analyzer::window_unfocused(ctx);
        });
        (obscured, unfocused)
    };

    let normal = egui::ViewportInfo {
        minimized: Some(false),
        focused: Some(true),
        inner_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 700.0))),
        ..Default::default()
    };
    assert_eq!(run_with_viewport(normal.clone(), true), (false, false));

    let minimized = egui::ViewportInfo {
        minimized: Some(true),
        ..normal.clone()
    };
    assert_eq!(run_with_viewport(minimized.clone(), true), (true, false));

    let zero_rect = egui::ViewportInfo {
        inner_rect: Some(Rect::ZERO),
        ..normal.clone()
    };
    assert_eq!(run_with_viewport(zero_rect, true), (true, false));

    let unfocused = egui::ViewportInfo {
        focused: Some(false),
        ..normal.clone()
    };
    assert_eq!(run_with_viewport(unfocused.clone(), false), (false, true));

    // Verify passive live clock cadence on a warmed-up context (30fps focused, 10fps unfocused, 1s obscured).
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "energy-cadence".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 443, b"tick");
    session
        .append_live(vec![protocol_analyzer_core::Observation {
            timestamp_ticks: Some(1_000_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }])
        .unwrap();
    app.load(session, String::new());
    app.follow_latest();
    app.remote_appending = true;
    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }

    let delay_for = |app: &mut Analyzer, vp: egui::ViewportInfo, focused: bool| {
        let mut raw = egui::RawInput {
            focused,
            ..Default::default()
        };
        raw.viewports.insert(egui::ViewportId::ROOT, vp);
        let out = ctx.run(raw, |ctx| app.update_capture(ctx));
        out.viewport_output[&egui::ViewportId::ROOT].repaint_delay
    };

    let focused_delay = delay_for(&mut app, normal, true);
    assert!(
        focused_delay > Duration::ZERO && focused_delay <= Duration::from_millis(40),
        "focused passive live clock should pace at ~30fps (33ms), got {focused_delay:?}"
    );
    let unfocused_delay = delay_for(&mut app, unfocused, false);
    assert!(
        unfocused_delay >= Duration::from_millis(50)
            && unfocused_delay <= Duration::from_millis(105),
        "unfocused passive live clock should pace at ~10fps (100ms), got {unfocused_delay:?}"
    );
    let obscured_delay = delay_for(&mut app, minimized, false);
    assert!(
        obscured_delay >= Duration::from_millis(900),
        "obscured live stream should back off to ~1s polling, got {obscured_delay:?}"
    );
}

#[test]
fn hidden_to_tray_marks_window_obscured_and_backs_off_live_capture_cadence() {
    let ctx = egui::Context::default();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "tray-obscured".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let data = synth_eth_ipv4_udp(50500, 443, b"tick");
    session
        .append_live(vec![protocol_analyzer_core::Observation {
            timestamp_ticks: Some(1_000_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }])
        .unwrap();
    app.load(session, String::new());
    app.follow_latest();
    app.remote_appending = true;
    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }

    let visible_vp = egui::ViewportInfo {
        minimized: Some(false),
        focused: Some(true),
        inner_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 700.0))),
        ..Default::default()
    };
    let mut raw = egui::RawInput {
        focused: true,
        ..Default::default()
    };
    raw.viewports.insert(egui::ViewportId::ROOT, visible_vp.clone());

    let mut obscured_before = true;
    let _ = ctx.run(raw.clone(), |ctx| {
        obscured_before = app.is_window_obscured(ctx);
    });
    assert!(!obscured_before);

    // Simulating Windows hide_workbench_to_tray (Visible(false) keeps minimized=false & non-zero rect).
    app.window_hidden_to_tray = true;
    let mut obscured_after = false;
    let out = ctx.run(raw, |ctx| {
        obscured_after = app.is_window_obscured(ctx);
        app.update_capture(ctx);
    });
    assert!(obscured_after);
    let tray_delay = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
    assert!(
        tray_delay >= Duration::from_millis(900),
        "window hidden to tray must back off live polling to ~1s, got {tray_delay:?}"
    );
}

#[test]
fn port_mode_actions_scope_idempotently_exclude_ports_and_inspect_frames() {
    use protocol_analyzer_paged_history::topology::Mode as TopologyMode;
    use topology_ui::TopologyInteractiveAction as TopologyAction;

    let ctx = egui::Context::default();
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "port-mode-actions".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frames = [
        synth_eth_ipv4_udp(54321, 443, b"https"),
        synth_eth_ipv4_udp(54322, 53, b"dns"),
    ];
    session
        .append_live(
            frames
                .into_iter()
                .enumerate()
                .map(|(i, data)| protocol_analyzer_core::Observation {
                    timestamp_ticks: Some((i as u64 + 1) * 100_000),
                    ticks_per_second: Some(1_000_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: data.len() as u32,
                    data,
                })
                .collect(),
        )
        .unwrap();
    app.load(session, String::new());
    app.main_view = MainView::Topology;

    let mut opts = topology_ui::indexed::PageOptions::default();
    opts.mode = TopologyMode::Port;
    topology_ui::indexed::activate(&ctx, &opts);
    let canvas = Rect::from_min_size(Pos2::ZERO, egui::vec2(960.0, 480.0));

    // 1. ScopePort is idempotent: selects port 443 and never toggles it off on repeat.
    app.apply_topology_action(&ctx, TopologyAction::ScopePort(443));
    assert!(app.selected_topology_ports().contains(&443));
    let after_first = app.packet_filters.clone();
    app.apply_topology_action(&ctx, TopologyAction::ScopePort(443));
    assert_eq!(app.packet_filters, after_first);
    assert!(app.selected_topology_ports().contains(&443));

    // 2. Deselecting the last port filter clears selected highlight on the Mode::Port graph.
    app.apply_topology_action(&ctx, TopologyAction::TogglePort(443));
    assert!(app.selected_topology_ports().is_empty());
    let graph = app.current_topology_in(&ctx, canvas);
    assert_eq!(graph.display_mode, TopologyMode::Port);
    assert!(graph
        .left_nodes
        .iter()
        .chain(&graph.right_nodes)
        .all(|n| !n.selected));

    // 3. ExcludePort(443) removes port 443 from Mode::Port topology graph (resident & paged context).
    app.apply_topology_action(&ctx, TopologyAction::ExcludePort(443));
    let graph = app.current_topology_in(&ctx, canvas);
    assert!(
        graph
            .left_nodes
            .iter()
            .chain(&graph.right_nodes)
            .all(|n| n.key != "443"),
        "excluded port 443 must be removed from Mode::Port topology graph"
    );
    assert!(
        graph
            .left_nodes
            .iter()
            .chain(&graph.right_nodes)
            .any(|n| n.key == "53"),
        "non-excluded port 53 must remain visible"
    );
    app.paged_map.mode = TopologyMode::Port;
    let port_ctx = app.topology_context().unwrap();
    assert_eq!(port_ctx.topology_port_exclusions().count(), 1);
    app.paged_map.mode = TopologyMode::Application;
    let app_ctx = app.topology_context().unwrap();
    assert_eq!(app_ctx.topology_port_exclusions().count(), 0);

    // 4. Local paged Mode::Port InspectPort drills into MainView::Packets with port filter & frame jump.
    app.apply_packet_filters(PacketFilterSet::default());
    let dir = crate::source::background_save_tests::TestDirectory::new();
    let cache_dir = dir.0.join("c");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let recording =
        crate::local_viewport::Recording::open_cached(&fixture, Some(cache_dir.as_path())).unwrap();
    let sections = recording.sections.clone();
    let total_frames = recording.frames;
    let provider = viewport_provider::ViewportProvider::new_local(
        crate::remote::range_view::RangeView::local(recording).unwrap(),
        sections,
        total_frames,
    )
    .unwrap();
    app.viewport_provider = Some(provider);
    app.main_view = MainView::Topology;
    app.apply_topology_action(
        &ctx,
        TopologyAction::InspectPort {
            port: 443,
            sample_frame: 0,
        },
    );
    assert_eq!(app.main_view, MainView::Packets);
    assert!(app.selected_topology_ports().contains(&443));
    assert_eq!(app.selected, Some(0));
    app.viewport_provider.as_mut().unwrap().join_local_worker();
}

#[cfg(target_os = "macos")]
#[test]
fn mac_lifecycle_reclaims_foreground_after_auth_and_hides_dock_on_minimize() {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut shared = SharedAnalyzer::new(&cc);

    // 1. Leaving CapturePhase::Starting (post-authorization) schedules foreground reclaim.
    shared.mac_last_capture_phase = platform::CapturePhase::Starting;
    let out = ctx.run(egui::RawInput::default(), |ctx| {
        shared.update_mac_window_lifecycle(ctx);
    });
    assert!(
        shared.mac_auth_refocus_at.is_some(),
        "completing macOS authorization should arm post-sheet refocus"
    );
    let cmds = &out.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(
        cmds.iter().any(|c| matches!(c, egui::ViewportCommand::Focus)),
        "completing macOS authorization must focus the workbench window"
    );

    // 2. Minimizing while attached to the top Menu Bar hides from Dock; reveal restores cleanly
    //    without bouncing back on a 1-frame stale minimized flag.
    let mut raw_min = egui::RawInput::default();
    raw_min
        .viewports
        .entry(egui::ViewportId::ROOT)
        .or_default()
        .minimized = Some(true);
    // Without a resident companion, minimizing must NOT hide from Dock (user needs Dock to restore).
    let _ = ctx.run(raw_min.clone(), |ctx| {
        shared.update_mac_window_lifecycle(ctx);
    });
    assert!(!shared.mac_hidden_to_menu_bar);

    // Simulate attached menu-bar companion state via reveal_mac_workbench grace window.
    shared.mac_hidden_to_menu_bar = true;
    shared.local.window_hidden_to_tray = true;
    let _ = ctx.run(raw_min.clone(), |ctx| {
        shared.reveal_mac_workbench(ctx);
        shared.update_mac_window_lifecycle(ctx);
    });
    assert!(!shared.mac_hidden_to_menu_bar);
    assert!(!shared.local.window_hidden_to_tray);
    assert!(shared.mac_restore_until.is_some());
}

#[test]
fn close_local_paged_readers_joins_and_clears_local_provider() {
    let mut app = test_app();
    let dir = crate::source::background_save_tests::TestDirectory::new();
    let cache_dir = dir.0.join("c");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let recording =
        crate::local_viewport::Recording::open_cached(&fixture, Some(cache_dir.as_path())).unwrap();
    let sections = recording.sections.clone();
    let total_frames = recording.frames;
    let provider = viewport_provider::ViewportProvider::new_local(
        crate::remote::range_view::RangeView::local(recording).unwrap(),
        sections,
        total_frames,
    )
    .unwrap();
    #[cfg(target_os = "macos")]
    {
        app.active_paged_source = Some(provider.source.clone());
    }
    app.viewport_provider = Some(provider);

    app.close_local_paged_readers();

    assert!(app.viewport_provider.is_none());
    #[cfg(target_os = "macos")]
    assert!(app.active_paged_source.is_none());
    // Repeated shutdown after teardown stays idempotent.
    app.close_local_paged_readers();
}

#[test]
fn request_action_blocks_destructive_switch_during_export_or_report_job() {
    let ctx = egui::Context::default();
    let mut app = test_app();
    let initial_generation = app.session_generation;

    let (_export_tx, export_rx) = std::sync::mpsc::channel();
    app.selection_export_rx = Some(export_rx);
    app.request_action(Action::Demo, &ctx);
    assert_eq!(app.session_generation, initial_generation);
    assert_eq!(app.status, "正在导出选区，请稍候。");
    app.selection_export_rx = None;

    let (_report_tx, report_rx) = std::sync::mpsc::channel();
    app.analysis_report_jobs.push(ReportJob {
        origin: ReportOrigin {
            workspace_remote: false,
            session_generation: initial_generation,
            copy_seq: 0,
        },
        destination: None,
        receive: report_rx,
    });
    app.request_action(Action::Demo, &ctx);
    assert_eq!(app.session_generation, initial_generation);
    assert_eq!(app.status, "正在生成分析报告，请稍候。");
    app.analysis_report_jobs.clear();
}

#[test]
fn presentation_motion_off_and_appearance_settings_controls() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    crate::platform::configure_fonts(&cc, &mut style);
    ctx.set_style(style);

    let mut app = Analyzer::new(&cc);
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    assert!(!presentation::current(&ctx).motion_off);
    presentation::change(&ctx, |s| s.motion_off = true);
    let rendered = ctx.run(
        egui::RawInput {
            time: Some(1.0),
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 560.0))),
            ..Default::default()
        },
        |ctx| {
            assert!(reduce_workbench_motion(ctx));
            egui::CentralPanel::default().show(ctx, |ui| {
                app.appearance_settings(ui);
            });
        },
    );
    assert!(
        visible_text(&rendered, |text| text.contains("减弱界面动效")).is_some(),
        "appearance settings should expose the reduced-motion checkbox"
    );
    #[cfg(windows)]
    assert!(
        visible_text(&rendered, |text| text.contains("空闲时关窗")).is_some(),
        "Windows appearance settings should expose idle close preferences"
    );
}

#[test]
fn idle_close_preference_aligns_with_windows_tray_lifecycle() {
    use crate::tray_windows::{TrayAction, TrayCloseDecision, TrayLifecycle};

    let ctx = egui::Context::default();
    presentation::load(&ctx, true);

    let mut tray = TrayLifecycle::default();
    let hide_when_idle =
        presentation::current(&ctx).idle_close == presentation::IdleClose::HideToTray;
    assert!(hide_when_idle);
    assert_eq!(
        tray.on_close_requested(true, false, false, hide_when_idle),
        TrayCloseDecision::HideToTray
    );

    presentation::change(&ctx, |s| s.idle_close = presentation::IdleClose::QuitApp);
    let hide_when_idle =
        presentation::current(&ctx).idle_close == presentation::IdleClose::HideToTray;
    assert!(!hide_when_idle);
    tray.on_action(TrayAction::Show);
    assert_eq!(
        tray.on_close_requested(true, false, false, hide_when_idle),
        TrayCloseDecision::AllowExit
    );

    // First Quit with unsaved capture or active remote recording triggers confirmation,
    // never silent auto-close; cancelling resets the pending quit cleanly.
    tray.on_action(TrayAction::Quit);
    assert!(!tray.should_auto_close_now(false, false, true, false));
    assert!(!tray.should_auto_close_now(false, false, false, true));
    assert!(tray.should_dispatch_confirm_close(false, false, true, true));
    tray.cancel_quit();
    assert!(!tray.quit_requested);
}

#[cfg(windows)]
#[test]
fn windows_tray_quit_preserves_unsaved_capture_and_cancels_cleanly() {
    use crate::tray_windows::TrayAction;

    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut shared = SharedAnalyzer::new(&cc);
    shared.local.unsaved = true;
    shared.windows_tray_lifecycle.on_action(TrayAction::Quit);

    // First pass dispatches a single confirmation close without clearing `unsaved`.
    let out = ctx.run(egui::RawInput::default(), |ctx| {
        assert!(!shared.update_windows_tray(ctx));
    });
    assert!(shared.local.unsaved, "tray quit must never silently clear unsaved data");
    assert!(shared.windows_tray_lifecycle.close_dispatched);
    let cmds = &out.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(cmds
        .iter()
        .any(|c| matches!(c, egui::ViewportCommand::Close)));

    // Cancelling the unsaved-capture close modal cancels the pending tray quit cleanly.
    shared.local.pending = Some(Action::Close);
    shared.local.cancel_pending_action();
    let _ = ctx.run(egui::RawInput::default(), |ctx| {
        assert!(!shared.update_windows_tray(ctx));
    });
    assert!(!shared.windows_tray_lifecycle.quit_requested);
    assert!(!shared.windows_tray_lifecycle.close_dispatched);
}

#[cfg(target_os = "macos")]
#[test]
fn mac_minimize_respects_show_menu_bar_and_restores_when_hidden_menu_bar_disabled() {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut shared = SharedAnalyzer::new(&cc);
    shared.local.test_menu_bar_companion = true;

    let mut raw_min = egui::RawInput::default();
    raw_min
        .viewports
        .entry(egui::ViewportId::ROOT)
        .or_default()
        .minimized = Some(true);

    // 1. With show_menu_bar == false, minimizing must NOT hide the workbench from the Dock.
    presentation::change(&ctx, |s| s.show_menu_bar = false);
    assert!(!presentation::current(&ctx).show_menu_bar);
    let _ = ctx.run(raw_min.clone(), |ctx| {
        shared.update_mac_window_lifecycle(ctx);
    });
    assert!(
        !shared.mac_hidden_to_menu_bar,
        "minimizing while show_menu_bar is disabled must keep the Dock icon"
    );
    assert!(!shared.local.window_hidden_to_tray);

    // 2. With show_menu_bar == true and a resident companion, minimizing hides to the menu bar.
    presentation::change(&ctx, |s| s.show_menu_bar = true);
    let _ = ctx.run(raw_min.clone(), |ctx| {
        shared.update_mac_window_lifecycle(ctx);
    });
    assert!(shared.mac_hidden_to_menu_bar);
    assert!(shared.local.window_hidden_to_tray);

    // 3. Disabling show_menu_bar while already hidden automatically restores the workbench.
    presentation::change(&ctx, |s| s.show_menu_bar = false);
    let restored = ctx.run(raw_min, |ctx| {
        shared.update_mac_window_lifecycle(ctx);
    });
    assert!(
        !shared.mac_hidden_to_menu_bar,
        "disabling show_menu_bar while hidden must automatically restore the workbench"
    );
    assert!(!shared.local.window_hidden_to_tray);
    assert!(shared.mac_restore_until.is_some());
    let cmds = &restored.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(
        cmds.iter()
            .any(|c| matches!(c, egui::ViewportCommand::Visible(true))),
        "auto-restore must make the workbench visible"
    );
    assert!(
        cmds.iter()
            .any(|c| matches!(c, egui::ViewportCommand::Minimized(false))),
        "auto-restore must unminimize the workbench"
    );
    assert!(
        cmds.iter().any(|c| matches!(c, egui::ViewportCommand::Focus)),
        "auto-restore must focus the workbench"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn mac_appearance_settings_renders_and_toggles_show_menu_bar() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    crate::platform::configure_fonts(&cc, &mut style);
    ctx.set_style(style);

    let mut app = Analyzer::new(&cc);
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    app.test_menu_bar_companion = true;
    assert!(presentation::current(&ctx).show_menu_bar);

    let render = |app: &mut Analyzer, time: f64, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                time: Some(time),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.appearance_settings(ui);
                });
            },
        )
    };

    let initial = render(&mut app, 1.0, vec![]);
    let toggle_pos = visible_text(&initial, |text| text.contains("在顶部状态栏显示"))
        .expect("macOS appearance settings should render the top status bar toggle")
        .center();
    assert!(visible_text(&initial, |text| text.contains("顶部状态栏")).is_some());
    assert!(visible_text(&initial, |text| text.contains("状态栏样式")).is_some());
    assert!(visible_text(&initial, |text| text.contains("空闲时关窗")).is_some());
    assert!(
        visible_text(&initial, |text| text.contains("状态栏已隐藏，空闲关窗将直接退出")).is_none()
    );

    // Clicking the checkbox turns show_menu_bar off and reveals the direct-quit hint.
    let _ = render(
        &mut app,
        1.1,
        timeline_pointer(toggle_pos, egui::PointerButton::Primary, true),
    );
    let after_off = render(
        &mut app,
        1.2,
        timeline_pointer(toggle_pos, egui::PointerButton::Primary, false),
    );
    assert!(
        !presentation::current(&ctx).show_menu_bar,
        "clicking the toggle should disable show_menu_bar"
    );
    assert!(
        visible_text(&after_off, |text| text.contains("状态栏已隐藏，空闲关窗将直接退出"))
            .is_some(),
        "disabling show_menu_bar should show the idle-close direct-quit hint"
    );

    // Dependent status-bar style controls are disabled while show_menu_bar == false.
    let icon_only_pos = visible_text(&after_off, |text| text == "仅图标")
        .expect("status bar style choices remain visible when dimmed")
        .center();
    let _ = render(
        &mut app,
        1.5,
        timeline_pointer(icon_only_pos, egui::PointerButton::Primary, true),
    );
    let _ = render(
        &mut app,
        1.6,
        timeline_pointer(icon_only_pos, egui::PointerButton::Primary, false),
    );
    assert_eq!(
        presentation::current(&ctx).effective_menu_bar_style(),
        presentation::MenuBarStyle::TotalRate,
        "status bar style controls must remain disabled while show_menu_bar is false"
    );

    // Clicking the checkbox again re-enables show_menu_bar and clears the hint.
    let toggle_pos = visible_text(&after_off, |text| text.contains("在顶部状态栏显示"))
        .expect("top status bar toggle should stay visible")
        .center();
    let _ = render(
        &mut app,
        2.0,
        timeline_pointer(toggle_pos, egui::PointerButton::Primary, true),
    );
    let after_on = render(
        &mut app,
        2.1,
        timeline_pointer(toggle_pos, egui::PointerButton::Primary, false),
    );
    assert!(
        presentation::current(&ctx).show_menu_bar,
        "clicking the toggle again should re-enable show_menu_bar"
    );
    assert!(
        visible_text(&after_on, |text| text.contains("状态栏已隐藏，空闲关窗将直接退出"))
            .is_none()
    );
}

#[test]
fn custom_track_dual_switches_default_true_toggle_independently_and_sync_watches() {
    let mut app = test_app();
    let proto_filter = |name: &str| {
        PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(name.into()),
        }]])
        .unwrap()
    };

    let tcp_id = app.add_custom_track("核心 TCP".into(), proto_filter("TCP"));
    let udp_id = app.add_custom_track("实时 UDP".into(), proto_filter("UDP"));

    assert!(app.custom_track(tcp_id).unwrap().visible);
    assert!(app.custom_track(tcp_id).unwrap().pin_to_status_bar);
    assert!(app.custom_track(udp_id).unwrap().visible);
    assert!(app.custom_track(udp_id).unwrap().pin_to_status_bar);

    // Hiding timeline track does not affect status-bar watch sync.
    app.set_custom_track_visible(tcp_id, false);
    assert!(!app.custom_track(tcp_id).unwrap().visible);
    assert!(app.custom_track(tcp_id).unwrap().pin_to_status_bar);
    let watches = app.compiled_status_watches();
    assert_eq!(watches.len(), 2);
    assert_eq!(watches[0].name, "核心 TCP");
    assert_eq!(watches[1].name, "实时 UDP");

    // Unpinning from status bar does not delete or hide the workbench timeline track.
    let udp_watch_id = watches[1].id.clone();
    assert!(app.apply_unpinned_watch_ids(&[udp_watch_id.clone()]));
    assert!(!app.apply_unpinned_watch_ids(&[udp_watch_id]));
    assert_eq!(app.custom_tracks.len(), 2);
    assert!(app.custom_track(udp_id).unwrap().visible);
    assert!(!app.custom_track(udp_id).unwrap().pin_to_status_bar);
    let watches = app.compiled_status_watches();
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0].name, "核心 TCP");

    // Portable preferences persist and restore both switches independently.
    let mut prefs = workbench_preferences::WorkbenchPreferences::default();
    app.merge_portable_preferences(&mut prefs);
    assert_eq!(prefs.rules.len(), 2);
    assert!(!prefs.rules[0].visible);
    assert!(prefs.rules[0].pin_to_status_bar);
    assert!(prefs.rules[1].visible);
    assert!(!prefs.rules[1].pin_to_status_bar);

    let mut restored = test_app();
    restored.load_saved_rules(&prefs.rules);
    assert_eq!(restored.custom_tracks.len(), 2);
    assert!(!restored.custom_tracks[0].visible);
    assert!(restored.custom_tracks[0].pin_to_status_bar);
    assert!(restored.custom_tracks[1].visible);
    assert!(!restored.custom_tracks[1].pin_to_status_bar);

    // Watch compilation is capped to MAX_STATUS_WATCHES.
    let mut capped = test_app();
    for port in 440..(440 + crate::live_telemetry::MAX_STATUS_WATCHES as u16 + 3) {
        let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Port {
                direction: source::AddressDirection::Either,
                range: port..=port,
            },
        }]])
        .unwrap();
        capped.add_custom_track(format!("端口 {port}"), filter);
    }
    assert_eq!(
        capped.compiled_status_watches().len(),
        crate::live_telemetry::MAX_STATUS_WATCHES
    );
}

#[test]
fn topology_port_pin_clear_selection_and_manager_dual_switch_ui() {
    use topology_ui::TopologyInteractiveAction as TopologyAction;

    let mut app = focus_context_test_app();
    app.initial_placement_pending = false;
    let ctx = timeline_test_context();

    // 1. PinPort creates a custom track pinned to BOTH timeline and status bar.
    app.apply_topology_action(&ctx, TopologyAction::PinPort(443));
    assert_eq!(app.custom_tracks.len(), 1);
    let track_id = app.custom_tracks[0].id;
    assert!(app.custom_tracks[0].visible);
    assert!(app.custom_tracks[0].pin_to_status_bar);
    assert!(app.timeline_tracks_expanded);

    // 2. ClearSelection clears both packet_filters and track_scope cleanly.
    app.choose_custom_track(track_id);
    test_protocol_filter(&mut app, FilterPredicate::Protocol("TCP".into()));
    assert_eq!(app.track_scope, TrackScope::Custom(track_id));
    assert!(!app.packet_filters.is_empty());
    app.apply_topology_action(&ctx, TopologyAction::ClearSelection);
    assert_eq!(app.track_scope, TrackScope::Overall);
    assert!(app.packet_filters.is_empty());

    // 3. ViewPackets switches cleanly to Packets view.
    app.switch_main_view(&ctx, MainView::Topology);
    app.apply_topology_action(&ctx, TopologyAction::ViewPackets);
    assert_eq!(app.main_view, MainView::Packets);

    // 4. Track manager renders independent "状态栏" toggle and lets clicking active track return to Overall.
    ctx.style_mut(|style| style.animation_time = 0.0);
    app.show_custom_tracks = true;
    app.choose_custom_track(track_id);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(840.0, 600.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let _ = render(&mut app, vec![]);
    let out = render(&mut app, vec![]);
    let status_bar_pos = visible_text(&out, |text| text == "状态栏")
        .expect("track manager must expose status-bar toggle")
        .center();
    render(
        &mut app,
        timeline_pointer(status_bar_pos, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(status_bar_pos, egui::PointerButton::Primary, false),
    );
    assert!(app.custom_track(track_id).unwrap().visible);
    assert!(!app.custom_track(track_id).unwrap().pin_to_status_bar);

    let track_name = app.custom_track(track_id).unwrap().display_name();
    let out = render(&mut app, vec![]);
    let name_pos = out
        .shapes
        .iter()
        .rev()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == track_name => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .expect("track name button in manager");
    render(
        &mut app,
        timeline_pointer(name_pos, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(name_pos, egui::PointerButton::Primary, false),
    );
    assert_eq!(
        app.track_scope,
        TrackScope::Overall,
        "clicking an already-focused custom track in manager must return to Overall"
    );
}

#[test]
fn build_131_unified_workbench_eliminates_duplicate_actions_and_idle_bars() {
    let ctx = timeline_test_context();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let mut app = focus_context_test_app();
    app.initial_placement_pending = false;
    app.main_view = MainView::Topology;
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1180.0, 680.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let count_label = |output: &egui::FullOutput, label: &str| {
        output
            .shapes
            .iter()
            .filter(|shape| matches!(&shape.shape, egui::Shape::Text(t) if t.galley.text() == label))
            .count()
    };

    // 1. Idle Topology: zero redundant bars, zero duplicate/selection actions, zero standalone protocol strip.
    let _ = render(&mut app, vec![]);
    let idle = render(&mut app, vec![]);
    for absent in [
        "清除选中",
        "清空",
        "钉选监控",
        "排除所选",
        "查看报文 →",
        "定位代表帧",
        "全部",
        "对比",
    ] {
        assert_eq!(
            count_label(&idle, absent),
            0,
            "idle topology must not paint '{absent}'"
        );
    }
    // Single unified main bar has view segments and compact right tools (mode & compare live inside `视图 · 应用`).
    for present in ["拓扑", "报文", "连接与诊断", "视图 · 应用", "筛选"] {
        assert_eq!(
            count_label(&idle, present),
            1,
            "unified main bar should paint '{present}' exactly once"
        );
    }

    // 2. Select a topology node -> unified focus strip renders each action EXACTLY ONCE.
    let node_pos = visible_text(&idle, |t| t == "test-process")
        .expect("topology process node")
        .center();
    for pressed in [true, false] {
        let _ = render(
            &mut app,
            timeline_pointer(node_pos, egui::PointerButton::Primary, pressed),
        );
    }
    let selected = render(&mut app, vec![]);
    assert!(!app.packet_filters.is_empty());
    assert_eq!(count_label(&selected, "排除所选"), 1);
    assert_eq!(count_label(&selected, "钉选监控"), 1);
    assert_eq!(count_label(&selected, "查看报文 →"), 1);
    assert_eq!(count_label(&selected, "清空"), 1);
    assert_eq!(count_label(&selected, "清除选中"), 0);
    assert_eq!(count_label(&selected, "定位代表帧"), 0);

    // 3. Click `排除所选` from the single focus strip -> flips selection to `!=` with rose ERROR_SURFACE chip.
    let exclude_pos = visible_text(&selected, |t| t == "排除所选")
        .expect("unified exclude button")
        .center();
    for pressed in [true, false] {
        let _ = render(
            &mut app,
            timeline_pointer(exclude_pos, egui::PointerButton::Primary, pressed),
        );
    }
    let excluded = render(&mut app, vec![]);
    let excl_chip = visible_text(&excluded, |t| t.contains("test-process") && t.ends_with('×'))
        .expect("rose exclusion chip after clicking 排除所选");
    let chip_fill = excluded
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(r)
                if r.rect.expand(1.0).contains_rect(excl_chip) && r.rect.width() < 320.0 =>
            {
                Some((r.rect.area(), r.fill))
            }
            _ => None,
        })
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, fill)| fill);
    assert_eq!(
        chip_fill,
        Some(theme::ERROR_SURFACE),
        "excluded (!=) chip must render with rose ERROR_SURFACE fill"
    );

    // 4. Add a quick search + click `清空` -> clears filters, track scope, and quick search in 1 click.
    app.packet_quick_search = "udp".into();
    app.rebuild_filter();
    let with_qs = render(&mut app, vec![]);
    assert!(visible_text(&with_qs, |t| t == "搜索: udp  ×").is_some());
    let clear_pos = visible_text(&with_qs, |t| t == "清空")
        .expect("unified clear button")
        .center();
    for pressed in [true, false] {
        let _ = render(
            &mut app,
            timeline_pointer(clear_pos, egui::PointerButton::Primary, pressed),
        );
    }
    assert!(app.packet_filters.is_empty());
    assert!(app.packet_quick_search.is_empty());
    assert_eq!(app.track_scope, TrackScope::Overall);
    let after_clear = render(&mut app, vec![]);
    assert_eq!(count_label(&after_clear, "清空"), 0);
    assert_eq!(count_label(&after_clear, "钉选监控"), 0);
}

#[test]
fn recorded_name_track_prepares_without_any_visible_custom_tracks() {
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation, ObservedFrame, SourceMetadata,
    };
    let ctx = timeline_test_context();
    let bytes = source::sample().raw(0).unwrap();
    let mut frames = Vec::new();
    for i in 0..8u64 {
        let name = if i % 2 == 0 { "alpha" } else { "beta" };
        let pid = if i % 2 == 0 { 100 + i as i32 } else { 200 };
        frames.push(ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(i * 100),
                ticks_per_second: Some(1_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            },
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(pid),
                    name: Some(name.into()),
                }),
                effective_process: None,
            }),
            direction: None,
        });
    }
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: Some("en0".into()),
        clock: None,
    })
    .unwrap();
    session.append_live_evidenced(frames).unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.custom_tracks.clear();
    assert!(app.custom_tracks.is_empty());

    let track_id = u64::MAX;
    let filter = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::ProcessName("alpha".into()),
        }],
    )
    .unwrap();
    app.session.set_custom_track(track_id, filter);
    app.session.set_custom_track_demand([track_id]);
    app.set_scope(TrackScope::RecordedName(track_id, "alpha".into()));
    assert!(
        app.custom_track_preparing(),
        "recorded-name track starts unprepared before advance_custom_tracks runs"
    );

    for _ in 0..4 {
        app.advance_custom_tracks(&ctx);
        if !app.custom_track_preparing() {
            break;
        }
    }
    assert!(
        !app.custom_track_preparing(),
        "recorded-name track must finish preparing even when no custom tracks are visible"
    );
    app.rebuild_filter();
    assert_eq!(app.packet_list_len(), 4);
}

#[test]
fn escape_precedence_closes_unsaved_modal_and_custom_tracks_and_blocks_shortcuts() {
    use egui::{Event, Key, Modifiers};
    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events: Vec<Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1100.0, 720.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let press_key = |key: Key| {
        vec![Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]
    };

    // 1. "unsaved-capture" modal closes cleanly on Escape via response.should_close().
    app.unsaved = true;
    app.pending = Some(Action::OpenDropped);
    app.pending_dropped_open = Some(PathBuf::from("/tmp/example.pcap"));
    let _ = render(&mut app, vec![]);
    let _ = render(&mut app, press_key(Key::Escape));
    assert!(app.pending.is_none(), "Escape must cancel unsaved-capture modal");
    assert!(
        app.pending_dropped_open.is_none(),
        "cancelling unsaved-capture modal must clear pending_dropped_open"
    );
    app.unsaved = false;

    // 2. "自定义轨道" window blocks single-key shortcuts and takes Escape before filter/drawer.
    app.main_view = MainView::Topology;
    app.show_custom_tracks = true;
    app.filter_panel_open = true;
    app.drawer_open = true;
    let _ = render(&mut app, vec![]);
    let _ = render(&mut app, press_key(Key::Num2));
    assert_eq!(
        app.main_view,
        MainView::Topology,
        "Num2 must not switch view behind custom tracks window"
    );
    let _ = render(&mut app, press_key(Key::I));
    assert!(
        app.drawer_open,
        "I must not toggle inspector behind custom tracks window"
    );
    let _ = render(&mut app, press_key(Key::Escape));
    assert!(
        !app.show_custom_tracks,
        "Escape must close custom tracks window first"
    );
    assert!(
        app.filter_panel_open && app.drawer_open,
        "closing custom tracks must leave lower layers untouched"
    );
}

#[test]
fn packet_list_page_and_home_end_navigation_and_remote_scroll_preservation() {
    use egui::{Event, Key, Modifiers};
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    let ctx = timeline_test_context();
    let bytes = source::sample().raw(0).unwrap();
    let frames = (0..64u64)
        .map(|i| Observation {
            timestamp_ticks: Some(i * 10),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        })
        .collect();
    let capture = Capture::from_observations(
        frames,
        SourceMetadata {
            backend: "test".into(),
            interface: Some("en0".into()),
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .unwrap();
    let mut app = test_app();
    app.load(source::from_capture(capture), String::new());
    app.main_view = MainView::Packets;
    app.rebuild_filter();

    let mut frame = eframe::Frame::_new_kittest();
    // Initial render computes packet-list page rows.
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 620.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    let mut press = |app: &mut Analyzer, key: Key| {
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 620.0))),
                events: vec![Event::Key {
                    key,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        );
    };
    press(&mut app, Key::Home);
    assert_eq!(app.selected, Some(63), "Home selects newest (top) row");
    press(&mut app, Key::PageDown);
    let after_pgdn = app.selected.expect("selected after PageDown");
    assert!(
        after_pgdn < 63,
        "PageDown must advance downward in newest-first order: got {after_pgdn}"
    );
    press(&mut app, Key::PageUp);
    assert_eq!(
        app.selected,
        Some(63),
        "PageUp returns to the top row"
    );
    press(&mut app, Key::End);
    assert_eq!(app.selected, Some(0), "End selects oldest (bottom) row");
    press(&mut app, Key::Home);
    assert_eq!(app.selected, Some(63), "Home jumps back to top row");
}

#[test]
fn custom_track_rename_input_guards_enter_and_escape_during_ime_composition() {
    use egui::{Event, ImeEvent, Key, Modifiers};
    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    let filter = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("TCP".into()),
        }],
    )
    .unwrap();
    let track_id = app.add_custom_track("TCP".into(), filter);
    app.timeline_tracks_expanded = true;
    app.show_custom_tracks = true;
    app.renaming_custom_track = Some(track_id);
    ctx.data_mut(|d| {
        d.insert_temp(
            egui::Id::new(("custom-track-rename-focus", app.session_generation)),
            track_id,
        );
    });
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events: Vec<Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 680.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let _ = render(&mut app, vec![]);
    let _ = render(&mut app, vec![]);
    assert_eq!(app.renaming_custom_track, Some(track_id));
    assert!(ctx.wants_keyboard_input(), "rename input must hold focus");

    // IME preedit + Enter commit must NOT save/close the rename box prematurely.
    let _ = render(&mut app, vec![Event::Ime(ImeEvent::Preedit("zhong".into()))]);
    let _ = render(
        &mut app,
        vec![
            Event::Ime(ImeEvent::Commit("中".into())),
            Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
        ],
    );
    assert_eq!(
        app.renaming_custom_track,
        Some(track_id),
        "IME commit Enter must not commit/close custom track rename"
    );

    // IME preedit + Escape cancel must NOT cancel the rename box or close the window.
    let _ = render(&mut app, vec![Event::Ime(ImeEvent::Preedit("wen".into()))]);
    let _ = render(
        &mut app,
        vec![
            Event::Ime(ImeEvent::Preedit(String::new())),
            Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
        ],
    );
    assert_eq!(
        app.renaming_custom_track,
        Some(track_id),
        "IME cancel Escape must not exit custom track rename"
    );
    assert!(app.show_custom_tracks);

    // Plain Escape (outside IME) cancels rename while keeping custom tracks window open.
    let _ = render(
        &mut app,
        vec![Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }],
    );
    assert_eq!(
        app.renaming_custom_track, None,
        "non-IME Escape must cancel custom track rename"
    );
    assert!(
        app.show_custom_tracks,
        "cancelling rename should keep custom tracks window open until the next Escape"
    );
}

#[test]
fn section_arrival_index_reuses_fixed_slot_across_generations_and_sections() {
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    let ctx = egui::Context::default();
    let bytes = source::sample().raw(0).unwrap();
    let frames = (0..6u32)
        .map(|i| Observation {
            timestamp_ticks: Some(u64::from(i) * 10),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: i % 2,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        })
        .collect();
    let capture = Capture::from_observations(
        frames,
        SourceMetadata {
            backend: "test".into(),
            interface: Some("en0".into()),
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .unwrap();
    let mut app = test_app();
    app.load(source::from_capture(capture), String::new());
    app.session.active_section = 0;
    let first = app
        .all_packet_section_index(&ctx)
        .expect("multi-section session builds arrival index");
    assert_eq!(first.lock().unwrap().ids, vec![0, 2, 4]);

    // Switching section reuses the exact same Arc slot and replaces ids cleanly.
    app.session.active_section = 1;
    let second = app
        .all_packet_section_index(&ctx)
        .expect("second section builds arrival index");
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(second.lock().unwrap().ids, vec![1, 3, 5]);

    // Bumping session_generation replaces the same slot without leaking old entries.
    app.session_generation += 1;
    app.session.active_section = 0;
    let third = app
        .all_packet_section_index(&ctx)
        .expect("new generation reuses arrival index slot");
    assert!(Arc::ptr_eq(&first, &third));
    assert_eq!(third.lock().unwrap().ids, vec![0, 2, 4]);
}

#[test]
fn journey_rx_disconnected_and_drop_guards_behave_safely() {
    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    let mut frame = eframe::Frame::_new_kittest();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 680.0));

    // 1. Disconnected journey_rx clears itself and reports an error status instead of spinning.
    let (tx, rx) = std::sync::mpsc::channel();
    drop(tx);
    app.journey_rx = Some(rx);
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(app.journey_rx.is_none());
    assert!(app.status.contains("意外结束"));

    // 2. Drag-and-drop respects selection_export_rx and pending guards even when !unsaved.
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let (_exp_tx, exp_rx) = std::sync::mpsc::channel();
    app.unsaved = false;
    app.selection_export_rx = Some(exp_rx);
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(screen),
            dropped_files: vec![egui::DroppedFile {
                path: Some(fixture.clone()),
                ..Default::default()
            }],
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(
        app.open_rx.is_none(),
        "drop must not start opening while selection export is active"
    );
    assert!(app.pending_dropped_open.is_none());
    assert!(app.status.contains("正在导出选区"));
    app.selection_export_rx = None;

    app.pending = Some(Action::Close);
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(screen),
            dropped_files: vec![egui::DroppedFile {
                path: Some(fixture),
                ..Default::default()
            }],
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(app.open_rx.is_none());
    assert!(matches!(app.pending, Some(Action::Close)));
    assert!(app.pending_dropped_open.is_none());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn stale_storage_inspection_with_mismatched_parent_is_ignored() {
    let ctx = timeline_test_context();
    let mut app = capture_save_test_app();
    let mut frame = eframe::Frame::_new_kittest();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let stale_status = crate::recording_storage_view::RecordingStorageStatus {
        source_parent: Some(PathBuf::from("/tmp/stale-parent")),
        ..Default::default()
    };
    tx.send(Ok((stale_status, None))).unwrap();
    app.storage_draft.selected_parent = None;
    app.managed_config = None;
    app.storage_inspection = Some(rx);
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 680.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(app.storage_inspection.is_none());
    assert!(
        app.storage_status.is_none(),
        "inspection result for cleared/mismatched parent must be discarded"
    );
}

#[test]
fn pending_zoom_factor_applies_at_frame_start_and_side_dock_holds_through_130_percent_scale() {
    let ctx = timeline_test_context();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.inspector_embedded = true;
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    let mut frame = eframe::Frame::_new_kittest();

    ctx.set_zoom_factor(1.3);
    assert!((ctx.zoom_factor() - 1.0).abs() < 0.0001);
    // 1280×820 at 130% scale is ~984.6×630.8 logical points: stays >= 960pt side-docked.
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(984.0, 630.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!((ctx.zoom_factor() - 1.3).abs() < 0.0001);

    let mut side_rect = None;
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(984.0, 630.0))),
            ..Default::default()
        },
        |ctx| side_rect = app.show_embedded_inspector(ctx),
    );
    let side_rect = side_rect.expect("side-docked embedded inspector at 984pt");
    assert!(
        side_rect.left() > 500.0 && side_rect.height() > 600.0,
        "984pt width must remain side-docked on the right: {side_rect:?}"
    );

    // Very short compact window (< 960pt) caps bottom-dock height so CentralPanel retains >= 168pt.
    let mut short_rect = None;
    let _ = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(820.0, 240.0))),
            ..Default::default()
        },
        |ctx| short_rect = app.show_embedded_inspector(ctx),
    );
    let short_rect = short_rect.expect("bottom-docked embedded inspector on compact short window");
    assert!(
        short_rect.height() <= 72.0,
        "bottom-dock max on 240pt height must clamp to 72pt instead of crushing CentralPanel: {short_rect:?}"
    );
}

#[test]
fn all_packets_mode_exits_on_filter_actions_and_legacy_auto_names_match_en_and_zh() {
    let ctx = timeline_test_context();
    let mut app = test_app();
    app.switch_to_packets(&ctx);

    let set_all_packets = |app: &Analyzer, ctx: &egui::Context| {
        ctx.data_mut(|data| {
            data.insert_temp(
                egui::Id::new(("show-all-packets", app.session_generation)),
                true,
            );
        });
        assert!(app.show_all_packets(ctx));
    };

    // 1. InspectorUiAction::FilterCondition exits All Packets mode.
    set_all_packets(&app, &ctx);
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Vec<inspector_ui::InspectorUiAction>>(egui::Id::new(
            "inspector-ui-actions-queue",
        ))
        .push(inspector_ui::InspectorUiAction::FilterCondition(
            FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("UDP".into()),
            },
        ));
    });
    app.drain_inspector_actions(&ctx);
    assert!(!app.show_all_packets(&ctx));
    assert!(!app.packet_filters.is_empty());

    // 2. Command::SwitchToFilter exits All Packets mode and opens filter panel.
    app.filter_panel_open = false;
    set_all_packets(&app, &ctx);
    app.execute_palette_command(&ctx, command_palette::Command::SwitchToFilter);
    assert!(!app.show_all_packets(&ctx));
    assert!(app.filter_panel_open);

    // 3. Command::ToggleFilterPanel while filter_panel_open was suspended in All Packets mode
    //    exits All Packets mode and keeps filter_panel_open = true.
    set_all_packets(&app, &ctx);
    app.execute_palette_command(&ctx, command_palette::Command::ToggleFilterPanel);
    assert!(!app.show_all_packets(&ctx));
    assert!(app.filter_panel_open);

    // 4. Command::ClearAllFilters exits All Packets mode and clears filters.
    set_all_packets(&app, &ctx);
    app.execute_palette_command(&ctx, command_palette::Command::ClearAllFilters);
    assert!(!app.show_all_packets(&ctx));
    assert!(app.packet_filters.is_empty());

    // 5. Legacy/default auto-track names recognize both English and Chinese forms.
    let tcp = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("TCP".into()),
        }],
    )
    .unwrap();
    for auto_name in [
        "协议 等于 TCP",
        "Protocol is TCP",
        "源地址 等于 10.0.0.1",
        "Source Addr is 10.0.0.1",
        "目的地址 等于 10.0.0.2",
        "Dest Addr is 10.0.0.2",
        "任一端口 等于 443",
        "Any Port is 443",
        "未筛选轨道",
        "Unfiltered Track",
    ] {
        assert!(
            is_legacy_auto_name(auto_name, &tcp),
            "expected {auto_name:?} to be recognized as auto track name"
        );
    }
    assert!(!is_legacy_auto_name("Core Production Lane", &tcp));
}

#[test]
fn upper_timeline_bar_uses_ink_title_unified_legend_and_tier2_track_partitioning() {
    let ctx = timeline_test_context();
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.timeline_tracks_expanded = true;
    app.load(source::sample(), "sample".into());
    let track_id = app.add_custom_track("ICMP 跟踪".into(), PacketFilterSet::default());
    app.set_scope(TrackScope::Custom(track_id));

    let mut frame = eframe::Frame::_new_kittest();
    let render = |app: &mut Analyzer, frame: &mut eframe::Frame| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 760.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, frame),
        )
    };
    let _ = render(&mut app, &mut frame);
    let out = render(&mut app, &mut frame);

    // 1. "时间轴" must render in INK (never link-blue ACCENT_STRONG).
    let timeline_title = out
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "时间轴" => {
                Some((t.galley.job.sections[0].format.color, t.pos))
            }
            _ => None,
        })
        .expect("timeline title");
    assert_eq!(
        timeline_title.0,
        theme::INK,
        "Timeline heading must use theme::INK, not blue ACCENT_STRONG"
    );

    // 2. Unified protocol legend sits once on the timeline primary bar (same row as 时间轴),
    //    NOT duplicated onto the Tier-2 multi-track sub-bar (`source::sample()` contains UDP frames).
    let udp_labels: Vec<_> = out
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "UDP" => {
                Some(t.galley.rect.translate(t.pos.to_vec2()))
            }
            _ => None,
        })
        .collect();
    assert!(
        udp_labels
            .iter()
            .any(|r| (r.center().y - timeline_title.1.y).abs() < 16.0),
        "UDP legend should appear on the primary timeline bar; title={timeline_title:?} udp={udp_labels:?}"
    );
    assert!(
        !udp_labels
            .iter()
            .any(|r| (r.center().y - visible_text(&out, |t| t == "对比轨道").unwrap().center().y).abs() < 12.0),
        "protocol legend must not be duplicated on the multi-track sub-bar"
    );

    // 3. Multi-track sub-bar renders left ("对比轨道", "聚焦轨道: ICMP 跟踪", single "返回总体")
    //    and right ("显示空轨", "＋ 新建轨道", "轨道管理") on the same Tier-2 row.
    let tracks_heading = visible_text(&out, |t| t == "对比轨道").expect("tracks heading");
    let idle_toggle = visible_text(&out, |t| t == "显示空轨").expect("idle toggle");
    let new_track = visible_text(&out, |t| t == "＋ 新建轨道").expect("new track button");
    let manage = visible_text(&out, |t| t == "轨道管理").expect("manage tracks button");
    assert!((tracks_heading.center().y - manage.center().y).abs() <= 2.0);
    assert!(tracks_heading.right() < idle_toggle.left());
    assert!(idle_toggle.right() < new_track.left());
    assert!(new_track.right() < manage.left());

    let back_to_all_count = out
        .shapes
        .iter()
        .filter(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "返回总体"))
        .count();
    assert_eq!(
        back_to_all_count, 1,
        "focused track must show exactly one 返回总体 pill (no duplicate button)"
    );
}

#[test]
fn split_bookmark_button_supports_left_mark_chevron_popup_and_right_click() {
    let ctx = timeline_test_context();
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(source::sample(), String::new());
    app.markers_ns.clear();
    assert!(app.can_add_bookmark());

    let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(640.0, 420.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        theme::control_row(ui);
                        app.bookmarks_menu(ui);
                    });
                });
            },
        )
    };

    let initial = render(&mut app, vec![]);
    let label_rect = visible_text(&initial, |t| t == "标记").expect("bookmark label");
    // 1. Left-clicking the main body immediately adds a bookmark.
    render(
        &mut app,
        timeline_pointer(label_rect.center(), egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(label_rect.center(), egui::PointerButton::Primary, false),
    );
    assert_eq!(app.markers_ns.len(), 1);
    assert!(!ctx.memory(|m| m.any_popup_open()));

    // 2. Left-clicking the trailing chevron segment opens the bookmark management popup.
    let updated = render(&mut app, vec![]);
    let updated_label = visible_text(&updated, |t| t == "标记 (1)").expect("updated bookmark label");
    let chevron_pos = Pos2::new(updated_label.right() + 18.0, updated_label.center().y);
    render(
        &mut app,
        timeline_pointer(chevron_pos, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(chevron_pos, egui::PointerButton::Primary, false),
    );
    let popup = render(&mut app, vec![]);
    assert!(
        ctx.memory(|m| m.any_popup_open()),
        "clicking split chevron must open bookmark list popup"
    );
    assert!(
        visible_text(&popup, |t| t == "清空").is_some(),
        "split popup must show bookmark management controls"
    );
}

#[test]
fn live_streaming_ruler_omits_half_clipped_edge_timestamps() {
    let ctx = timeline_test_context();
    presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
    let mut app = test_app();
    app.initial_placement_pending = false;
    let raw = source::sample().raw(0).unwrap();
    let mut live = Session::new_live(
        protocol_analyzer_core::SourceMetadata {
            backend: "live-test".into(),
            interface: Some("en0".into()),
            clock: None,
        },
    )
    .unwrap();
    // 30s live capture starting at a clean wall-clock epoch so a tick lands right near left edge.
    let origin_secs = 1_700_000_000_i64;
    live.append_live(vec![
        protocol_analyzer_core::Observation {
            timestamp_ticks: Some(0),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(origin_secs),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw.clone(),
        },
        protocol_analyzer_core::Observation {
            timestamp_ticks: Some(30_000),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(origin_secs),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw,
        },
    ])
    .unwrap();
    app.load(live, String::new());
    app.remote_appending = true;
    app.follow_live = true;
    // Choose a view whose left edge lands 0.2s before a 5s boundary so x - half < rect.left().
    app.view = (4.8, 34.8);

    let out = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(900.0, 220.0))),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.timeline(ui, false);
            });
        },
    );
    let chart_rect = out
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Rect(r) if r.stroke.color == theme::HAIRLINE && r.rect.width() > 300.0 => {
                Some(r.rect)
            }
            _ => None,
        })
        .expect("detail chart rect");
    for s in &out.shapes {
        if let egui::Shape::Text(t) = &s.shape {
            let txt = t.galley.text();
            if txt.contains(':') && txt.len() >= 8 {
                let bounds = t.galley.rect.translate(t.pos.to_vec2());
                assert!(
                    bounds.left() >= chart_rect.left() - 0.5
                        && bounds.right() <= chart_rect.right() + 0.5,
                    "live ruler tick {txt:?} at {bounds:?} must not bleed across chart bounds {chart_rect:?}"
                );
            }
        }
    }
}

#[test]
fn paged_recorded_name_track_aligns_without_phantom_expander_indent() {
    let ctx = timeline_test_context();
    let mut g1 = timeline_ui::TimelineProtocolGeometry::default();
    let mut g2 = timeline_ui::TimelineProtocolGeometry::default();
    let out = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(720.0, 140.0))),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let _ = timeline_ui::draw_paged_traffic_row(
                    ui,
                    "A 端 ff02::1",
                    None,
                    (0.0, 30.0),
                    None,
                    false,
                    TrackScope::Custom(1),
                    ChartStyle::Smooth,
                    timeline_ui::LaneOverlays::default(),
                    &mut g1,
                );
                let _ = timeline_ui::draw_paged_traffic_row(
                    ui,
                    "verge-mihomo",
                    None,
                    (0.0, 30.0),
                    None,
                    false,
                    TrackScope::RecordedName(2, "verge-mihomo".into()),
                    ChartStyle::Smooth,
                    timeline_ui::LaneOverlays::default(),
                    &mut g2,
                );
            });
        },
    );
    let custom_r = visible_text(&out, |t| t == "A 端 ff02::1").expect("custom track label");
    let app_r = visible_text(&out, |t| t == "verge-mihomo").expect("recorded-name track label");
    assert!(
        (custom_r.left() - app_r.left()).abs() <= 6.0,
        "paged RecordedName label must not have a phantom 20pt indent: custom={custom_r:?} app={app_r:?}"
    );
}
