use super::*;

struct Case {
    shared: SharedAnalyzer,
    ctx: egui::Context,
    frame: eframe::Frame,
    _tmp: TempDir,
}
impl Case {
    fn open(label: &str, path: &Path) -> Self {
        let dir = TempDir::new(label);
        let (shared, ctx, frame) = open_local_paged(path, Some(dir.0.join("cache")));
        ctx.style_mut(|style| style.animation_time = 0.);
        Self {
            shared,
            ctx,
            frame,
            _tmp: dir,
        }
    }
    fn render(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
        run_shared(&mut self.shared, &self.ctx, &mut self.frame, events)
    }
    fn until(&mut self, accept: impl Fn(&egui::FullOutput) -> bool) -> egui::FullOutput {
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let out = self.render(Vec::new());
            if accept(&out) {
                return out;
            }
            assert!(
                Instant::now() < deadline,
                "missing control: {:?}",
                rendered_texts(&out)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn click(&mut self, label: &str) {
        let locate = |out: &egui::FullOutput| visible_text(out, |s| s == label);
        let out = self.until(|out| locate(out).is_some());
        let at = locate(&out).unwrap().center();
        self.render(vec![egui::Event::PointerMoved(at)]);
        for pressed in [true, false] {
            self.render(timeline_pointer(at, egui::PointerButton::Primary, pressed));
        }
    }
}

#[test]
fn inspector_process_rule_reaches_packets_track_and_raw_frame() {
    use source::packet_filter::{FilterCondition, FilterPredicate, FilterRelation};
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let source = protocol_analyzer_core::Capture::open(&path).unwrap();
    let mut case = Case::open("pa-process-filter", &path);
    case.shared.local.switch_to_packets(&case.ctx);
    pump_local_until_idle(&mut case.shared, &case.ctx, &mut case.frame);
    let before = case.shared.local.view;
    let process = FilterPredicate::Application(Some(source::AppKey {
        name: Some("demo-ping".into()),
        pid: Some(42002),
        effective: false,
    }));
    let apply = |case: &mut Case, predicate| {
        inspector_ui::push_inspector_action(&case.ctx, inspector_ui::InspectorUiAction::FilterCondition(
            FilterCondition { relation: FilterRelation::Is, predicate }
        ));
        case.render(Vec::new());
        pump_local_until_idle(&mut case.shared, &case.ctx, &mut case.frame);
        case.shared.local.viewport_provider.as_ref().unwrap().rows
            .iter().map(|r| r.packet_id).collect::<Vec<_>>()
    };
    assert_eq!(apply(&mut case, process), [6, 5, 4, 3]);
    let rule = case.shared.local.packet_filters.clone();
    case.shared.local.pin_investigation_filter(&case.ctx, "demo-ping".into(), rule.clone());
    let count = case.shared.local.custom_tracks.len();
    case.shared.local.pin_investigation_filter(&case.ctx, "same process".into(), rule.clone());
    assert_eq!(case.shared.local.custom_tracks.len(), count);
    let echo = FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::from_type_number(8));
    assert_eq!(apply(&mut case, echo), [3]);
    case.click("#3");
    pump_local_until_idle(&mut case.shared, &case.ctx, &mut case.frame);
    let app = &case.shared.local;
    let detail = app.viewport_provider.as_ref().unwrap().detail.as_ref().expect("selected frame");
    assert_eq!(detail.row.packet_id, 3);
    assert_eq!(detail.raw, source.packets[2].data);
    assert_eq!(app.view, before);
    assert!(app.custom_tracks.iter().any(|t| t.visible && t.filter == rule));
}

#[test]
fn transaction_frame_button_reveals_the_recorded_bytes_then_restores_query() {
    use inspector_ui::AnalysisMode;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/fixtures/analysis-demo.pcap");
    let raw = protocol_analyzer_core::Capture::open(&path).unwrap();
    let mut case = Case::open("pa-drill-frame", &path);
    presentation::change(&case.ctx, |s| s.language = crate::i18n::Language::ZhCn);
    case.shared
        .local
        .switch_analysis(&case.ctx, AnalysisMode::Transactions);
    let before = (
        &case.shared.local.view,
        &case.shared.local.selection,
        &case.shared.local.packet_filters,
    );
    let before = (*before.0, *before.1, before.2.clone());
    let is_id = |s: &str| {
        s.strip_prefix('#')
            .is_some_and(|id| id.parse::<usize>().is_ok_and(|n| n > 0))
    };
    let out = case.until(|o| visible_text(o, is_id).is_some());
    let label = rendered_texts(&out).into_iter().find(|s| is_id(s)).unwrap();
    let id = label[1..].parse::<usize>().unwrap();
    case.click(&label);
    assert_eq!(case.shared.local.main_view, MainView::Packets);
    assert_eq!(case.shared.local.selected, Some(id - 1));
    pump_local_until_idle(&mut case.shared, &case.ctx, &mut case.frame);
    let reader = case.shared.local.viewport_provider.as_ref().unwrap();
    assert!(reader.rows.iter().any(|r| r.packet_id == id as u64));
    let detail = reader.detail.as_ref().expect("selected frame resolved");
    assert_eq!(detail.row.packet_id, id as u64);
    assert_eq!(detail.raw, raw.packets[id - 1].data);
    case.click("‹ 返回分析");
    let app = &case.shared.local;
    assert_eq!(app.main_view, MainView::Diagnostics);
    assert_eq!(app.diagnostics_mode, AnalysisMode::Transactions);
    assert_eq!(
        (app.view, app.selection, app.packet_filters.clone()),
        before
    );
    assert!(!app.drawer_open);
    case.until(|o| visible_text(o, |s| s == label).is_some());
}

impl Case {
    fn tap(&mut self, at: egui::Pos2) {
        self.render(vec![egui::Event::PointerMoved(at)]);
        for pressed in [true, false] {
            self.render(timeline_pointer(at, egui::PointerButton::Primary, pressed));
        }
    }
}

#[test]
fn hidden_neighbour_to_relation_and_raw_frame_and_back_through_the_same_views() {
    let dir = TempDir::new("off-page-peer");
    let path = dir.0.join("paired.pcap");
    let mut raw = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    let mut expected = Vec::new();
    // Only the smallest left node talks to .99. The default first page
    // cannot display all 31 addresses on the right.
    for i in 1..=31 {
        let mut packet =
            synth_eth_ipv4_tcp(50101, 443, 16, 4096, if i == 31 { &[] } else { &[7; 120] });
        packet[26..30].copy_from_slice(&[192, 0, 2, if i == 31 { 2 } else { 1 }]);
        packet[30..34].copy_from_slice(&[198, 51, 100, if i == 31 { 99 } else { i }]);
        if i == 31 {
            expected = packet.clone()
        }
        for field in [
            1_700_000_000u32,
            u32::from(i) * 1200,
            packet.len() as u32,
            packet.len() as u32,
        ] {
            raw.extend_from_slice(&field.to_le_bytes())
        }
        raw.extend_from_slice(&packet);
    }
    std::fs::write(&path, raw).unwrap();
    let mut case = Case::open("pa-explore-peer", &path);
    presentation::change(&case.ctx, |s| s.language = crate::i18n::Language::ZhCn);
    let base = case.until(|o| visible_text(o, |s| s == "192.0.2.2").is_some());
    assert!(visible_text(&base, |s| s == "198.51.100.99").is_none());
    let label = visible_text(&base, |s| s == "192.0.2.2").unwrap().center();
    let card = base
        .shapes
        .iter()
        .find_map(|sh| match &sh.shape {
            egui::Shape::Rect(r)
                if r.rect.contains(label) && r.rect.height() < 48. && r.rect.width() > 110. =>
            {
                Some(r.rect)
            }
            _ => None,
        })
        .expect("visible endpoint");
    let old = case.shared.local.view;
    case.tap(card.right_center() + egui::vec2(17., 0.));
    let focused = case.until(|o| {
        visible_text(o, |s| s == "198.51.100.99").is_some()
            && visible_text(o, |s| s == "‹ 返回全图").is_some()
    });
    assert_eq!(
        case.shared.local.paged_map.current().unwrap().total_frames,
        1
    );
    let bridge = focused
        .shapes
        .iter()
        .find_map(|sh| match &sh.shape {
            egui::Shape::CubicBezier(b) => Some(b.sample(0.4)),
            _ => None,
        })
        .expect("one actual relationship");
    // Use the point from the very first map frame, before counts
    // have settled. It must still be on the link when the counts arrive.
    let stable = pump_local_until_idle(&mut case.shared, &case.ctx, &mut case.frame);
    let late = stable
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::CubicBezier(b) => Some(b.sample(0.4)),
            _ => None,
        })
        .unwrap();
    assert_eq!(bridge, late);
    case.tap(bridge);
    assert_eq!(case.shared.local.main_view, MainView::Diagnostics);
    case.click("#31");
    pump_local_until_idle(&mut case.shared, &case.ctx, &mut case.frame);
    let reader = case.shared.local.viewport_provider.as_ref().unwrap();
    assert_eq!(reader.rows.len(), 1);
    assert_eq!(reader.detail.as_ref().unwrap().raw, expected);
    case.click("‹ 返回分析");
    case.click("‹ 返回拓扑");
    case.until(|o| visible_text(o, |s| s == "198.51.100.99").is_some());
    case.click("‹ 返回全图");
    case.until(|o| visible_text(o, |s| s == "192.0.2.1").is_some());
    assert!(case.shared.local.packet_filters.is_empty());
    assert!(!case.shared.local.paged_map.options.related_only);
    assert_eq!(
        case.shared.local.paged_map.current().unwrap().total_frames,
        31
    );
    assert_eq!(case.shared.local.view, old);
}
