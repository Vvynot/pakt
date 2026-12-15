//! Interaction tests exercise egui's layout, clipping, focus and hit testing.
//! Geometry assertions use logical points so they work across window scales.
use super::*;
use crate::packet_filter_ui::{quick_condition as condition, Field as Input};
use egui::{Context, Event, FullOutput, Key, Modifiers, PointerButton, Rect, Ui};

fn surface<T>(
    ctx: &Context,
    width: f32,
    events: Vec<Event>,
    mut draw: impl FnMut(&mut Ui) -> T,
) -> (FullOutput, T) {
    let mut result = None;
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 465.),
            )),
            events,
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| result = Some(draw(ui)));
        },
    );
    (output, result.unwrap())
}

fn hit(output: &FullOutput, matches: impl Fn(&str) -> bool) -> Rect {
    output
        .shapes
        .iter()
        .find_map(|shape| {
            let egui::Shape::Text(text) = &shape.shape else {
                return None;
            };
            if !matches(text.galley.text()) {
                return None;
            }
            let rect = text.galley.rect.translate(text.pos.to_vec2());
            shape.clip_rect.contains(rect.center()).then_some(rect)
        })
        .unwrap_or_else(|| {
            panic!(
                "visible labels: {:?}",
                output
                    .shapes
                    .iter()
                    .filter_map(|shape| {
                        if let egui::Shape::Text(t) = &shape.shape {
                            Some(t.galley.text())
                        } else {
                            None
                        }
                    })
                    .take(22)
                    .collect::<Vec<_>>()
            )
        })
}

fn click(rect: Rect) -> Vec<Event> {
    let pos = rect.center();
    let mouse = |pressed| Event::PointerButton {
        pos,
        pressed,
        button: PointerButton::Primary,
        modifiers: Modifiers::NONE,
    };
    vec![Event::PointerMoved(pos), mouse(true), mouse(false)]
}

#[test]
fn toolbar_popup_removes_exactly_one_long_hidden_filter() {
    let ctx = Context::default();
    crate::theme::install_numeric_font(&ctx);
    let labels = (0..9)
        .map(|i| format!("App-{i}-{}", "example".repeat(12)))
        .collect::<Vec<_>>();
    let filter = PacketFilterSet::new(
        FilterMode::Any,
        labels
            .iter()
            .map(|label| condition(Input::App, label, false).unwrap())
            .collect(),
    )
    .unwrap();
    let frame = |events| {
        surface(&ctx, 820., events, |ui| {
            show_active_filter_banner(
                ui,
                12,
                &filter,
                Some(800_000),
                Some(2_000_000),
                false,
                &|_| None,
            )
            .filter_outcome
            .filter
        })
    };
    let (closed, _) = frame(vec![]);
    let more = hit(&closed, |s| s.starts_with("+9"));
    let summary = hit(&closed, |s| s.starts_with("命中 "));
    assert!(more.right() < summary.left());
    assert!((more.center().y - summary.center().y).abs() <= 1.);
    frame(click(more));
    frame(vec![]);
    let (opened, _) = frame(vec![]);
    let close = hit(&opened, |s| s == "×");
    assert!(close.bottom() < 465.);
    let (_, next) = frame(click(close));
    let remaining = next.expect("clicking the visible × removes that tag");
    let predicates: Vec<_> = remaining.groups().flatten().flatten().collect();
    assert_eq!(predicates.len(), 8);
    assert!(!predicates.contains(&condition(Input::App, &labels[0], false).unwrap()));
    for label in &labels[1..] {
        assert!(predicates.contains(&condition(Input::App, label, false).unwrap()));
    }
}

#[test]
fn toolbar_sidebar_exposes_every_overflow_category_on_a_small_display() {
    let ctx = Context::default();
    let mut current = visual_filter::State::default();
    let model = Model {
        indexed: true,
        matching_frames: 500_000,
        ..Default::default()
    };
    let mut frame = |events| {
        surface(&ctx, 319., events, |ui| {
            visual_filter::show_compact(ui, &mut current, &model)
        })
    };
    let (first, _) = frame(vec![]);
    let combo = hit(&first, |s| s == "更多");
    let advanced = hit(&first, |s| s == "高级筛选…");
    assert!(combo.right() < advanced.left());
    frame(click(combo));
    frame(vec![]);
    let (open, _) = frame(vec![]);
    let pick = hit(&open, |s| s == "方向");
    frame(click(pick));
    let (selected, _) = frame(vec![]);
    hit(&selected, |s| s == "选择方向");
    hit(&selected, |s| s == "排除");
    let add = hit(&selected, |s| s == "添加");
    assert!(add.right() <= 319.);
}

#[test]
fn toolbar_search_keeps_geometry_and_escape_clears_only_its_input() {
    let ctx = Context::default();
    let mut input = String::new();
    let key = egui::Id::new("field-query");
    let mut frame = |events| {
        surface(&ctx, 270., events, |ui| {
            let mut row = super::super::workbench_bar::CompactBar::new(ui, "fields", 0.);
            let r = super::super::workbench_bar::search_edit(
                &mut row.leading,
                key,
                &mut input,
                "查找",
                13.,
            );
            (r.rect, r.changed(), input.clone())
        })
    };
    let (_, (before, _, _)) = frame(vec![]);
    frame(click(before));
    let (_, (after, changed, text)) = frame(vec![Event::Text("TCP".into())]);
    assert!(changed);
    assert_eq!(text, "TCP");
    assert_eq!(before, after);
    let (filled, _) = frame(vec![]);
    let clear = hit(&filled, |s| s == "×");
    assert!(clear.left() > before.right());
    let (_, (rect, changed, text)) = frame(click(clear));
    assert!(changed && text.is_empty());
    assert_eq!(rect, before);
    frame(vec![Event::Text("443".into())]);
    let (_, (_, changed, text)) = frame(vec![Event::Key {
        key: Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    }]);
    assert!(changed && text.is_empty());
}

#[test]
fn toolbar_typed_choices_round_trip_with_domains_directions_and_exclusions() {
    let mut state = State::default();
    let inputs = [
        (Input::EitherAddress, "192.0.2.1", false),
        (Input::EitherAddress, "2001:db8::cafe", false),
        (Input::SourcePort, "443", false),
        (Input::SourcePort, "80", false),
        (Input::DestinationPort, "8000–8080", true),
        (Input::SourceAddress, "192.0.2.0/24", true),
        (Input::DestinationAddress, "02:00:00:00:00:11", false),
        (Input::Direction, "出站", false),
        (Input::Pid, "41", false),
        (Input::CapturedLength, "48-1200", false),
        (Input::App, "Browser", false),
    ];
    for (field, text, negated) in inputs {
        let term = condition(field, text, negated).unwrap();
        append_condition(&mut state, term.clone());
        append_condition(&mut state, term);
    }
    let combined_filter = combined(&state);
    let groups = combined_filter.groups().collect::<Vec<_>>();
    assert_eq!(groups.len(), inputs.len() - 2);
    assert_eq!(groups.iter().filter(|r| r.len() == 2).count(), 2);
    let all = combined_filter
        .groups()
        .flatten()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(all.len(), inputs.len());
    for (key, text, negated) in inputs {
        assert!(
            all.contains(&condition(key, text, negated).unwrap()),
            "{key:?} {text}"
        );
    }
    let mut restored = State::default();
    sync_external_filter(&mut restored, &combined_filter);
    assert_eq!(active_fields(&state), active_fields(&restored));
    assert_eq!(combined_filter, combined(&restored));
    for (key, text) in [
        (Input::Pid, "0"),
        (Input::EitherAddress, "bad IP"),
        (Input::SourcePort, "65536"),
        (Input::DestinationPort, "53-52"),
        (Input::CapturedLength, "-1"),
        (Input::Direction, "↓"),
    ] {
        assert!(condition(key, text, false).is_err());
    }
}

#[test]
fn track_scope_banner_renders_chip_enables_clear_and_reports_clear_track_scope() {
    let ctx = Context::default();
    crate::theme::install_numeric_font(&ctx);
    let empty = PacketFilterSet::default();
    let frame = |filter: &PacketFilterSet, track: Option<&str>, events| {
        surface(&ctx, 960., events, |ui| {
            show_active_filter_banner_with_options(
                ui,
                42,
                filter,
                ActiveBannerConfig {
                    matched: Some(120),
                    total: Some(1_000),
                    on_topology: true,
                    track_scope_label: track,
                    quick_search: None,
                    exclude_disabled_reason: None,
                },
                &|_| None,
            )
        })
    };
    let (rendered, _) = frame(&empty, Some("wpscloudsvr"), vec![]);
    let chip = hit(&rendered, |s| s == "轨道: wpscloudsvr  ×");
    let ratio = hit(&rendered, |s| s == "命中 120 / 1,000 帧");
    let clear = hit(&rendered, |s| s == "清空");
    assert!(chip.right() < ratio.left() && ratio.right() < clear.left());
    assert!((chip.center().y - clear.center().y).abs() <= 1.0);
    // Without regular filter conditions, "钉选监控" and "排除所选" are omitted on a track-only banner.
    assert!(rendered.shapes.iter().all(|shape| match &shape.shape {
        egui::Shape::Text(t) => !matches!(t.galley.text(), "钉选监控" | "排除所选"),
        _ => true,
    }));

    // Clicking the leading track chip clears the track scope.
    let (_, chip_outcome) = frame(&empty, Some("wpscloudsvr"), click(chip));
    assert!(chip_outcome.clear_track_scope);
    assert!(chip_outcome.filter_outcome.filter.is_none());

    // Clicking "清空" with only a track scope also sets clear_track_scope.
    let (_, clear_outcome) = frame(&empty, Some("wpscloudsvr"), click(clear));
    assert!(clear_outcome.clear_track_scope);

    // When both a track scope and a regular filter are active, the track chip leads,
    // clicking it preserves regular filters, and clicking "清空" clears both.
    let tcp = toggle_protocol_filter(&ctx, 42, Some("TCP"));
    let (combined_out, _) = frame(&tcp, Some("wpscloudsvr"), vec![]);
    let combined_chip = hit(&combined_out, |s| s == "轨道: wpscloudsvr  ×");
    let proto_chip = hit(&combined_out, |s| s == "协议: TCP  ×");
    let combined_exclude = hit(&combined_out, |s| s == "排除所选");
    let combined_pin = hit(&combined_out, |s| s == "钉选监控");
    let combined_clear = hit(&combined_out, |s| s == "清空");
    assert!(combined_chip.right() < proto_chip.left());
    assert!(combined_exclude.right() < combined_pin.left() && combined_pin.right() < combined_clear.left());

    let (_, exclude_active) = frame(&tcp, Some("wpscloudsvr"), click(combined_exclude));
    assert!(exclude_active.exclude_selection);

    let (_, pin_active) = frame(&tcp, Some("wpscloudsvr"), click(combined_pin));
    assert!(pin_active.filter_outcome.add_track);
    assert!(!pin_active.clear_track_scope);

    let (_, chip_only) = frame(&tcp, Some("wpscloudsvr"), click(combined_chip));
    assert!(chip_only.clear_track_scope);
    assert!(chip_only.filter_outcome.filter.is_none());

    let (_, clear_both) = frame(&tcp, Some("wpscloudsvr"), click(combined_clear));
    assert!(clear_both.clear_track_scope);
    assert!(clear_both
        .filter_outcome
        .filter
        .expect("clearing all filters empties active packet filter")
        .is_empty());
}

#[test]
fn swr_pending_indicator_debounces_brief_refreshes_but_keeps_initial_pending() {
    let ctx = Context::default();
    crate::theme::install_numeric_font(&ctx);
    let empty = PacketFilterSet::default();
    let facets = vec![("TCP".to_owned(), 80, 8_000)];
    let run = |paged: LocalPagedFacets<'_>| {
        surface(&ctx, 320., vec![], |ui| {
            show_compact_local_paged(ui, 122, &empty, paged, None);
        });
    };

    // Initial unready state (no snapshot yet) reports pending immediately.
    run(LocalPagedFacets {
        matching_frames: None,
        count_pending: true,
        protocol_facets: None,
        facets_pending: true,
        analytics: None,
        analytics_pending: false,
        filter_error: None,
    });
    {
        let shared = shared_state(&ctx, 122);
        let state = shared.lock().unwrap();
        assert!(!state.model.has_snapshot);
        assert!(state.model.pending);
    }

    // Publish first snapshot.
    run(LocalPagedFacets {
        matching_frames: Some(80),
        count_pending: false,
        protocol_facets: Some(&facets),
        facets_pending: false,
        analytics: None,
        analytics_pending: false,
        filter_error: None,
    });
    {
        let shared = shared_state(&ctx, 122);
        let state = shared.lock().unwrap();
        assert!(state.model.has_snapshot);
        assert!(!state.model.pending);
    }

    // Brief background refresh while SWR data is visible suppresses pending badge.
    run(LocalPagedFacets {
        matching_frames: None,
        count_pending: true,
        protocol_facets: None,
        facets_pending: true,
        analytics: None,
        analytics_pending: false,
        filter_error: None,
    });
    {
        let shared = shared_state(&ctx, 122);
        let state = shared.lock().unwrap();
        assert!(state.model.has_snapshot);
        assert!(!state.model.pending);
    }

    // Once pending lasts >= 450ms, pending becomes visible again.
    {
        let shared = shared_state(&ctx, 122);
        let mut state = shared.lock().unwrap();
        state.pending_since =
            Some(std::time::Instant::now() - PENDING_INDICATOR_DELAY - std::time::Duration::from_millis(20));
    }
    run(LocalPagedFacets {
        matching_frames: None,
        count_pending: true,
        protocol_facets: None,
        facets_pending: true,
        analytics: None,
        analytics_pending: false,
        filter_error: None,
    });
    {
        let shared = shared_state(&ctx, 122);
        let state = shared.lock().unwrap();
        assert!(state.model.has_snapshot);
        assert!(state.model.pending);
    }
}

#[test]
fn indexed_drawer_candidates_emit_add_condition_for_address_process_port_length_and_direction() {
    use crate::remote::range_view::{
        EndpointSummaryRow, PagedAnalytics, PagedDiagnostics, PortSummaryRow, ProcessSummaryRow,
    };

    let ctx = Context::default();
    crate::theme::install_numeric_font(&ctx);
    let analytics = PagedAnalytics {
        endpoints: vec![
            EndpointSummaryRow {
                address: "192.0.2.10".into(),
                frames: 120,
                bytes: 24_000,
            },
            EndpointSummaryRow {
                address: "2001:db8::5".into(),
                frames: 30,
                bytes: 6_000,
            },
        ],
        processes: vec![
            ProcessSummaryRow {
                pid: Some(41),
                name: Some("curl".into()),
                frames: 50,
                bytes: 10_000,
            },
            ProcessSummaryRow {
                pid: Some(42),
                name: Some("curl".into()),
                frames: 25,
                bytes: 5_000,
            },
        ],
        ports: vec![PortSummaryRow {
            port: 443,
            frames: 90,
            bytes: 18_000,
        }],
        diagnostics: PagedDiagnostics::default(),
    };
    let model = Model {
        indexed: true,
        matching_frames: 150,
        has_snapshot: true,
        paged_analytics: Some(analytics),
        paged_analytics_pending: false,
        ..Default::default()
    };
    let mut state = visual_filter::State::default();
    let frame = |state: &mut visual_filter::State, events| {
        surface(&ctx, 560., events, |ui| {
            visual_filter::show_compact(ui, state, &model)
        })
    };

    // Protocol tab initially does not require analytics.
    assert!(!state.indexed_needs_analytics());
    let (out, _) = frame(&mut state, vec![]);

    // 1. Address tab: clicking 192.0.2.10 emits EitherAddress condition.
    let addr_tab = hit(&out, |s| s == "地址");
    frame(&mut state, click(addr_tab));
    assert!(state.indexed_needs_analytics());
    let (out, _) = frame(&mut state, vec![]);
    let addr_row = hit(&out, |s| s == "192.0.2.10");
    let (_, actions) = frame(&mut state, click(addr_row));
    assert!(actions.contains(&Action::AddCondition(
        condition(Input::EitherAddress, "192.0.2.10", false).unwrap()
    )));

    // 2. Port tab: clicking "443 · HTTPS/QUIC" emits EitherPort(443..=443).
    let port_tab = hit(&out, |s| s == "端口");
    frame(&mut state, click(port_tab));
    assert!(state.indexed_needs_analytics());
    let (out, _) = frame(&mut state, vec![]);
    let port_row = hit(&out, |s| s == "443 · HTTPS/QUIC");
    let (_, actions) = frame(&mut state, click(port_row));
    assert!(actions.contains(&Action::AddCondition(
        condition(Input::EitherPort, "443", false).unwrap()
    )));

    // 3. Process tab: clicking deduplicated "curl" emits ProcessName("curl").
    let proc_tab = hit(&out, |s| s == "应用");
    frame(&mut state, click(proc_tab));
    assert!(state.indexed_needs_analytics());
    let (out, _) = frame(&mut state, vec![]);
    let proc_row = hit(&out, |s| s == "curl");
    let (_, actions) = frame(&mut state, click(proc_row));
    assert!(actions.contains(&Action::AddCondition(
        condition(Input::App, "curl", false).unwrap()
    )));

    // 4. Length tab: clicking "64–127 B" emits CapturedLength(64..=127).
    let len_tab = hit(&out, |s| s == "帧长");
    frame(&mut state, click(len_tab));
    assert!(!state.indexed_needs_analytics());
    let (out, _) = frame(&mut state, vec![]);
    let len_pill = hit(&out, |s| s == "64–127 B");
    let (_, actions) = frame(&mut state, click(len_pill));
    assert!(actions.contains(&Action::AddCondition(FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::CapturedLength(64..=127),
    })));

    // 5. Direction tab: clicking quick pill "入站" emits Direction(Inbound).
    let dir_tab = hit(&out, |s| s == "方向");
    frame(&mut state, click(dir_tab));
    assert!(!state.indexed_needs_analytics());
    let (out, _) = frame(&mut state, vec![]);
    hit(&out, |s| s == "选择方向");
    let inbound = hit(&out, |s| s == "入站");
    let (_, actions) = frame(&mut state, click(inbound));
    assert!(actions.contains(&Action::AddCondition(FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Direction(protocol_analyzer_core::PacketDirection::Inbound),
    })));

    // 6. Port filter toggle helpers mirror host filter behavior.
    let empty = PacketFilterSet::default();
    let p443 = toggle_port_filter(&ctx, 301, &empty, 443);
    assert_eq!(selected_ports_in_filter(&p443), HashSet::from([443]));
    let p443_or_53 = toggle_port_filter(&ctx, 301, &p443, 53);
    assert_eq!(
        selected_ports_in_filter(&p443_or_53),
        HashSet::from([443, 53])
    );
    let only_53 = toggle_port_filter(&ctx, 301, &p443_or_53, 443);
    assert_eq!(selected_ports_in_filter(&only_53), HashSet::from([53]));
    let excl_53 = toggle_exclude_port_filter(&ctx, 301, &only_53, 53);
    assert!(selected_ports_in_filter(&excl_53).is_empty());
    assert!(!excl_53.is_empty());
    let cleared = toggle_exclude_port_filter(&ctx, 301, &excl_53, 53);
    assert!(cleared.is_empty());
    assert!(!local_paged_needs_analytics(&ctx, 301));
}

#[test]
fn context_focus_strip_styles_excluded_chips_rose_and_routes_exclude_and_quick_search() {
    let ctx = Context::default();
    crate::theme::install_numeric_font(&ctx);

    let included = PacketFilterSet::new(
        FilterMode::All,
        vec![condition(Input::App, "curl", false).unwrap()],
    )
    .unwrap();
    let excluded = PacketFilterSet::new(
        FilterMode::All,
        vec![condition(Input::App, "noise", true).unwrap()],
    )
    .unwrap();
    let mixed = included.intersect(&excluded);

    let frame = |filter: &PacketFilterSet,
                 quick_search: Option<&str>,
                 exclude_disabled_reason: Option<&'static str>,
                 events| {
        surface(&ctx, 1024., events, |ui| {
            show_active_filter_banner_with_options(
                ui,
                77,
                filter,
                ActiveBannerConfig {
                    matched: Some(42),
                    total: Some(200),
                    on_topology: true,
                    track_scope_label: None,
                    quick_search,
                    exclude_disabled_reason,
                },
                &|_| None,
            )
        })
    };

    // 1. Positive chip uses blue SELECTION fill; excluded (`!=`) chip uses rose ERROR_SURFACE fill.
    let (rendered, _) = frame(&mixed, Some("dns"), None, vec![]);
    let pos_chip = hit(&rendered, |s| s == "应用: curl  ×");
    let excl_chip = hit(&rendered, |s| s.contains("noise") && s.ends_with('×'));
    let search_chip = hit(&rendered, |s| s == "搜索: dns  ×");
    let exclude_btn = hit(&rendered, |s| s == "排除所选");
    let clear_btn = hit(&rendered, |s| s == "清空");
    let chip_fill = |rect: Rect| {
        rendered
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(r) if r.rect.expand(1.0).contains_rect(rect) && r.rect.width() < 300.0 => {
                    Some((r.rect.area(), r.fill))
                }
                _ => None,
            })
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, fill)| fill)
    };
    assert_eq!(chip_fill(pos_chip), Some(crate::theme::SELECTION));
    assert_eq!(chip_fill(excl_chip), Some(crate::theme::ERROR_SURFACE));
    assert_eq!(chip_fill(search_chip), Some(crate::theme::SELECTION));

    // 2. Clicking quick-search chip clears only quick_search without mutating packet filters.
    let (_, qs_outcome) = frame(&mixed, Some("dns"), None, click(search_chip));
    assert!(qs_outcome.clear_quick_search);
    assert!(qs_outcome.filter_outcome.filter.is_none());

    // 3. Clicking `排除所选` emits exclude_selection when enabled, and ignores clicks when disabled.
    let (_, excl_outcome) = frame(&mixed, Some("dns"), None, click(exclude_btn));
    assert!(excl_outcome.exclude_selection);
    let (_, disabled_outcome) = frame(
        &mixed,
        Some("dns"),
        Some("当前远端按视窗读取暂不支持排除节点"),
        click(exclude_btn),
    );
    assert!(!disabled_outcome.exclude_selection);

    // 4. Clicking `清空` clears both packet filters and quick search in one click.
    let (_, clear_outcome) = frame(&mixed, Some("dns"), None, click(clear_btn));
    assert!(clear_outcome.clear_quick_search);
    assert!(clear_outcome
        .filter_outcome
        .filter
        .expect("clearing empties packet filter")
        .is_empty());
}
