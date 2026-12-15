//! Opt-in integration run. Send ordinary egui pointer events to the real
//! rendered workbench. Transport interruption and a private save destination
//! are injected; no other host, interface or persisted profile may be used.
use super::*;
#[path="host_loopback_check.rs"]
mod host_loopback;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Local,
    Connected,
    Topology,
    CloseLocal,
    CloseAsk,
    CloseResume,
    CloseStop,
    CloseFinish,
    OpenExisting,
    OpenResults,
    ReadExisting,
    CloseExisting,
    VerifyOverview,
    CompleteReplay,
    HostMenu,
    ResumeView,
    Packets,
    Detail,
    Neighbours,
    SameFlow,
    Offline,
    Rejoined,
    Growing,
    Drag,
    Confirm,
    Pinned,
    Exported,
    Exercise,
    Seal,
    Copy,
    Replay,
    Done,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Isolated,
    HostLoopback,
    IndexedLoopback,
    ReadOnlyCatalog,
}

pub(super) struct Run {
    out: PathBuf,
    step: Step,
    pointer: std::collections::VecDeque<egui::Event>,
    since: Instant,
    capture: Option<&'static str>,
    source: Option<crate::remote::feed::SourceId>,
    initial: u64,
    resumed: u64,
    sealed: u64,
    ordinal: u64,
    raw: Vec<u8>,
    target: Target,
    review_close: bool,
    offline_session: bool,
    stress: bool,
    crossed: Option<(Instant, u64)>,
    exported: u64,
    count_before: u64,
    gestures: u32,
    count_probe: (u64, u64, u64), // previous watermark, confirmed, pending
    gesture_view: Option<(f64, f64)>,
}

fn targets(ctx: &egui::Context) -> Vec<(String, Pos2)> {
    let layers: Vec<_> = ctx.memory(|m| m.layer_ids().collect());
    ctx.graphics(|g| {
        let mut list = Vec::new();
        for layer in layers {
            let Some(v) = g.get(layer) else { continue };
            for s in v.all_entries() {
                if let egui::Shape::Text(t) = &s.shape {
                    let rect = t
                        .galley
                        .rect
                        .translate(t.pos.to_vec2())
                        .intersect(s.clip_rect);
                    if rect.is_positive() {
                        list.push((t.galley.text().into(), rect.center()));
                    }
                }
            }
        }
        list
    })
}

impl Run {
    pub(super) fn new(app: &mut Analyzer) -> Option<Self> {
        let (config, mut target) = match (
            std::env::var_os("PA_ISOLATED_AGENT_CONFIG"),
            std::env::var_os("PA_HOST_LOOPBACK_CONFIG"),
            std::env::var_os("PA_REMOTE_CATALOG_CHECK"),
        ) {
            (Some(path), None, None) => (PathBuf::from(path), Target::Isolated),
            (None, Some(path), None) => (PathBuf::from(path), Target::HostLoopback),
            (None, None, Some(path)) => (PathBuf::from(path), Target::ReadOnlyCatalog),
            (None, None, None) => return None,
            _ => panic!("choose one QA service only"),
        };
        let out = config.with_extension("native");
        let store = crate::remote::config::RemoteConfigStore::load_from(&config).unwrap();
        let cfg = store.active_config();
        assert!(
            cfg.strict_host_key
                && cfg.service_start_command.is_empty()
                && cfg.auto_connect
                && !app.capture_busy()
        );
        if target == Target::ReadOnlyCatalog {
            let legacy=cfg.state_dir.ends_with("/.local/state/protocol-analyzer")
                && cfg.agent_bin.ends_with("/.local/libexec/protocol-analyzer/protocol-analyzer-agent");
            let indexed=cfg.state_dir=="/home/analyst/.local/state/protocol-analyzer-112"
                && cfg.agent_bin=="/home/analyst/.local/libexec/protocol-analyzer/build112/protocol-analyzer-agent";
            assert!(cfg.host=="capture-node" && cfg.port.is_none() && (legacy || indexed));
        } else if target == Target::HostLoopback {
            let token = std::env::var("PA_HOST_LOOPBACK_TOKEN").unwrap();
            assert!(token.len() == 32 && token.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(cfg.host == "capture-node" && cfg.port.is_none()
                && cfg.state_dir == format!("/run/user/1000/pa-verify-{token}/state"));
            match cfg.agent_bin.as_str() {
                "/home/analyst/.local/libexec/protocol-analyzer/build112/protocol-analyzer-agent" => {
                    target=Target::IndexedLoopback;
                }
                "/home/analyst/.local/libexec/protocol-analyzer/protocol-analyzer-agent" => (),
                _=>panic!("not an approved loopback test agent"),
            }
        } else {
            assert!(
                cfg.host == "remote-host"
                    && cfg.state_dir.contains("/qa110-")
                    && cfg.state_dir.ends_with("/state")
                    && cfg.agent_bin.contains("/qa110-")
            );
        }
        std::fs::create_dir(&out).unwrap();
        app.remote = crate::remote::Remote::from_store(store);
        Some(Self {
            out,
            step: Step::Local,
            pointer: Default::default(),
            since: Instant::now(),
            capture: None,
            source: None,
            initial: 0,
            resumed: 0,
            sealed: 0,
            ordinal: 0,
            raw: Vec::new(),
            target,
            review_close: target == Target::Isolated && std::env::var("PA_ISOLATED_CLOSE").as_deref() == Ok("1"),
            offline_session: target == Target::Isolated && std::env::var("PA_ISOLATED_REPLAY").as_deref() == Ok("1"),
            stress: std::env::var("PA_ISOLATED_STRESS").as_deref() == Ok("1"),
            crossed: None,
            exported: 0,
            count_before: 0,
            gestures: 0,
            count_probe: (0, 0, 0),
            gesture_view: None,
        })
    }
    pub(super) fn inject(&mut self, input: &mut egui::RawInput) {
        if let Some(event) = self.pointer.pop_front() {
            input.events.push(event);
        }
    }
    fn next(&mut self, step: Step) {
        eprintln!(
            "REMOTE_UI {:?} -> {step:?} ms={:.1}",
            self.step,
            self.since.elapsed().as_secs_f64() * 1000.
        );
        self.since = Instant::now();
        self.step = step;
    }
    fn click(&mut self, ctx: &egui::Context, step: Step, pick: impl Fn(&str, Pos2) -> bool) {
        let Some((label, pos)) = targets(ctx).into_iter().find(|(s, p)| pick(s, *p)) else {
            return;
        };
        eprintln!("REMOTE_UI click={label} at={pos:?}");
        self.pointer.push_back(egui::Event::PointerMoved(pos));
        for pressed in [true, false] {
            self.pointer.push_back(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
        }
        self.next(step);
    }
    fn shot(&mut self, ctx: &egui::Context, name: &'static str) {
        self.capture = Some(name);
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
    }
    fn save_screenshot(&mut self, ctx: &egui::Context) {
        let Some(name) = self.capture else { return };
        let Some(img) = ctx.input(|i| {
            i.events.iter().find_map(|v| match v {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        }) else {
            return;
        };
        let mut ppm = format!("P6\n{} {}\n255\n", img.width(), img.height()).into_bytes();
        ppm.reserve(img.pixels.len() * 3);
        for pixel in &img.pixels {
            ppm.extend_from_slice(&pixel.to_array()[..3]);
        }
        std::fs::write(self.out.join(format!("{name}.ppm")), ppm).unwrap();
        self.capture = None;
    }
    // A pre-authorized, legacy Agent with a private throwaway state directory.
    // Do not take screenshots or save a copy of a host recording.
    pub(super) fn after(&mut self, shared: &mut SharedAnalyzer, ctx: &egui::Context) -> bool {
        let remote = &mut shared.local.remote;
        let view = shared.remote_pane.as_mut();
        ctx.request_repaint_after(Duration::from_millis(32));
        let timeout = match self.step {
            Step::Copy => 600,
            Step::Done => 150,
            Step::Growing => 200,
            Step::OpenResults | Step::Packets | Step::Detail if self.offline_session => 300,
            Step::Exercise => 115,
            Step::Exported => 180,
            _ => 35,
        };
        if self.since.elapsed() > Duration::from_secs(timeout) {
            if self.target != Target::Isolated {
                eprintln!(
                    "REMOTE_LOOPBACK timeout at {:?}, state={:?}",
                    self.step,
                    remote.selected_source_state()
                );
                std::process::exit(3)
            }
            let visible: Vec<_> = targets(ctx).into_iter().take(24).map(|(s, _)| s).collect();
            eprintln!("REMOTE_UI timeout step={:?} status={} selected={:?} capture={:?} labels={visible:?}",self.step,remote.source_status(),remote.selected_source_state(),self.capture);
            if let Some(v) = view {
                eprintln!(
                    "REMOTE_UI selected={:?} opened={} alive={} embedded={}",
                    v.selected,
                    v.drawer_open,
                    v.drawer_alive,
                    v.use_embedded_inspector()
                );
                if let Some(p) = &v.viewport_provider {
                    eprintln!("REMOTE_UI main={:?} head={} rows={} detail={} provider_error={:?} filter_error={:?}",v.main_view,p.through_id,p.rows.len(),p.detail.is_some(),p.error,p.filter_error);
                }
            }
            if let Some(v) = shared.remote_pane.as_ref() {
                eprintln!(
                    "REMOTE_UI status={} view={:?} selection={:?} blocker={:?}",
                    v.status,
                    v.view,
                    v.selection,
                    v.selection_export_blocker()
                )
            }
            std::process::exit(3)
        }
        self.save_screenshot(ctx);
        if !self.pointer.is_empty()
            || self.capture.is_some()
            || self.since.elapsed() < Duration::from_millis(180)
        {
            return true;
        }
        if self.target == Target::ReadOnlyCatalog {
            // No service start, no opening stopped sessions, no data-plane actions.
            match self.step {
                Step::Local => self.click(ctx, Step::Connected, |s, p| s == "远端" && p.y < 60.),
                Step::Connected if remote.interactive_ready() => {
                    assert!(remote.needs_first_session() && remote.selected_source().is_none());
                    let labels = targets(ctx);
                    let has = |label:&str| labels.iter().any(|(s,_)| s==label);
                    if !has("开始监听") || !has("wlp2s0") 
                        || (remote.has_recordings() && !has("打开已有录制")) {
                        return true;
                    }
                    self.shot(ctx, "ready");
                    self.next(Step::ResumeView);
                }
                Step::ResumeView => self.click(ctx, Step::Done, |s, p| s == "本机" && p.y < 60.),
                Step::Done if !remote.open => {
                    assert!(remote.selected_source().is_none());
                    eprintln!(
                        "REMOTE_CATALOG passed hosts={} opening_capture=false",
                        remote.profiles().len()
                    );
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return false;
                }
                _ => {}
            }
            return true;
        }
        if matches!(self.target,Target::HostLoopback|Target::IndexedLoopback) {
            return self.drive_host_loopback(ctx, remote, view);
        }
        match self.step {
            Step::Local => self.click(ctx, Step::Connected, |s, p| s == "远端" && p.y < 60.),
            Step::Connected if remote.open && (if self.offline_session { remote.lab_replay_ready() } else { remote.lab_fresh() }) => {
                self.shot(ctx, "connected");
                if self.offline_session {
                    self.click(ctx, Step::OpenExisting, |s, _| s == "打开已有录制");
                } else {
                    self.click(ctx, Step::Topology, |s, _| s == "开始监听");
                }
            }
            Step::OpenExisting => {
                self.click(ctx, Step::OpenResults, |s,_| s.contains("lo") && s.ends_with(" 帧"));
            }
            Step::OpenResults => {
                let Some((id, count, true)) = remote.selected_source() else {return true};
                assert!(id.session.starts_with("pa-soak-"));
                assert_eq!(remote.selected_source_state(),Some("stopped"));
                let Some(v)=view else {return true};
                if v.paged_map.current().is_none() || !v.viewport_provider.as_ref().is_some_and(|p|p.viewport.is_some()) {
                    return true;
                }
                eprintln!("REMOTE_UI replay-open n={count} range={:?}",v.view);
                self.initial=count;
                self.shot(ctx,"map");
                self.next(Step::ReadExisting);
            }
            Step::ReadExisting => {
                self.click(ctx, Step::Packets, |s,p| s.starts_with("报文") && p.y>75.);
            }
            Step::CloseExisting => {
                assert!(self.raw.windows(8).any(|s|s==b"PA-SOAK-"));
                assert!((1..=self.initial).contains(&self.ordinal));
                eprintln!("REMOTE_UI replay-confirmed n={} id={} bytes={}",self.initial,self.ordinal,self.raw.len());
                self.click(ctx, Step::VerifyOverview, |s,p|s=="拓扑" && p.y>75.);
            }
            Step::VerifyOverview => {
                let Some(v) = view.filter(|v| v.main_view == MainView::Topology) else { return true };
                let Some(p) = v.viewport_provider.as_ref() else { return true };
                assert!(p.error.is_none(),"{:?}",p.error);
                let Some(overview) = p.overview.as_ref() else { return true };
                let (Some(facets),false) = p.protocol_facets_snapshot() else { return true };
                let sum = |rows:&[(String,Vec<usize>)]|rows.iter().flat_map(|(_,counts)|counts).sum::<usize>() as u64;
                assert_eq!(sum(&overview.protocols),self.initial);
                assert_eq!(facets.iter().map(|(_,n,_)| n).sum::<u64>(),self.initial);
                let bytes = sum(overview.wire_bytes.as_deref().unwrap());
                assert!(bytes>=self.initial*42);
                assert!(v.view.1 - v.view.0 < 31.);
                if v.paged_map.current().is_none() {return true;}
                eprintln!("REMOTE_UI overview-confirmed n={} wire-bytes={} facets={:?}",self.initial,bytes,facets);
                self.shot(ctx, "overview");
                self.next(Step::CompleteReplay);
            }
            Step::CompleteReplay => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return false;
            }
            Step::Topology => {
                let Some((id, n, true)) = remote.selected_source() else {
                    return true;
                };
                let Some(v) = view else { return true };
                if n < 1100
                    || v.paged_map.current().is_none()
                    || !v
                        .viewport_provider
                        .as_ref()
                        .is_some_and(|p| p.is_remote_indexed() && p.viewport.is_some())
                {
                    return true;
                }
                self.initial = n;
                self.source = Some(id);
                self.shot(ctx, "live");
                if self.review_close {
                    self.click(ctx, Step::CloseLocal, |s,p| s == "本机" && p.y < 60.);
                } else {
                    self.click(ctx, Step::HostMenu, |s, p| s.contains("remote-host") && p.y < 40.);
                }
            }
            Step::CloseLocal if !remote.open => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                self.next(Step::CloseAsk);
            }
            Step::CloseAsk if targets(ctx).iter().any(|(s,_)| s=="远端还在录制") => {
                self.shot(ctx, "close-review");
                self.click(ctx, Step::CloseResume, |s,_| s=="取消");
            }
            Step::CloseResume => {
                let Some((id, n, true)) = remote.selected_source() else { return true };
                assert_eq!(self.source.as_ref(),Some(&id));
                assert!(!remote.open);
                if n <= self.initial + 300 || self.since.elapsed() < Duration::from_secs(4) { return true; }
                assert!(remote.background_recording_known()==Some(true));
                self.resumed = n;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                self.next(Step::CloseStop);
            }
            Step::CloseStop => {
                self.click(ctx, Step::CloseFinish, |s,_| s == "停止并关闭");
            }
            Step::CloseFinish => {
                if remote.selected_source_state()==Some("stopped") {
                    let (id,n,connected)=remote.selected_source().expect("same recording after stop");
                    assert!(connected, "stop must be confirmed by a connected server");
                    assert_eq!(self.source.as_ref(),Some(&id));
                    assert!(n>=self.resumed && !remote.open);
                    eprintln!("REMOTE_UI close-confirmed initial={} after_cancel={} final={}",self.initial,self.resumed,n);
                    // Production close logic, rather than the test, must dismiss the window.
                    return false;
                }
            }
            Step::HostMenu if targets(ctx).iter().any(|(s, _)| s == "查看已封存片段") => {
                self.shot(ctx, "session-menu");
                self.click(ctx, Step::ResumeView, |s, p| {
                    s.contains("remote-host") && p.y < 40.
                });
            }
            Step::ResumeView if !targets(ctx).iter().any(|(s, _)| s == "查看已封存片段") => {
                self.click(ctx, Step::Packets, |s, p| {
                    s.starts_with("报文") && p.y > 75.
                });
            }
            Step::Packets => {
                let Some(v) = view.filter(|v| v.main_view == MainView::Packets) else {
                    return true;
                };
                let Some(p) = &v.viewport_provider else {
                    return true;
                };
                if p.rows.len() < 2 {
                    return true;
                }
                self.shot(ctx, "rows");
                self.click(ctx, Step::Detail, |s, p| s == "UDP" && p.y > 320.);
            }
            Step::Detail => {
                let Some(v) = view
                    .filter(|v| v.drawer_open && (v.drawer_alive || v.use_embedded_inspector()))
                else {
                    return true;
                };
                let Some(d) = v
                    .viewport_provider
                    .as_ref()
                    .and_then(|p| p.detail.as_ref())
                    .filter(|d| !d.raw.is_empty())
                else {
                    return true;
                };
                self.raw = d.raw.to_vec();
                self.ordinal = d.row.packet_id;
                self.shot(ctx, "selected");
                if self.offline_session {
                    self.next(Step::CloseExisting);
                    return true;
                }
                v.pending_open_stream_disclosure = true;
                self.next(Step::Neighbours);
            }
            Step::Neighbours => {
                let Some(v) = view else { return true };
                let Some(p) = v.viewport_provider.as_ref() else {
                    return true;
                };
                let (Some(rows), false) = p.local_flow_snapshot(self.ordinal) else {
                    return true;
                };
                assert!(rows.len() <= 128);
                assert_eq!(
                    rows.iter().filter(|r| r.packet_id == self.ordinal).count(),
                    1
                );
                assert!(rows
                    .windows(2)
                    .all(|pair| (pair[0].time_ns, pair[0].packet_id)
                        < (pair[1].time_ns, pair[1].packet_id)));
                let next = rows
                    .iter()
                    .filter(|r| r.packet_id != self.ordinal)
                    .min_by_key(|r| r.packet_id.abs_diff(self.ordinal))
                    .unwrap()
                    .packet_id;
                eprintln!(
                    "REMOTE_UI neighbours={} from={} to={} head={}",
                    rows.len(),
                    self.ordinal,
                    next,
                    p.through_id
                );
                self.ordinal = next;
                v.open_inspector_frame((next - 1) as usize, false);
                self.next(Step::SameFlow);
            }
            Step::SameFlow => {
                let Some(v) = view else { return true };
                let Some(d) = v
                    .viewport_provider
                    .as_ref()
                    .and_then(|p| p.detail.as_ref())
                    .filter(|d| d.row.packet_id == self.ordinal && !d.raw.is_empty())
                else {
                    return true;
                };
                self.raw = d.raw.to_vec();
                assert!(self.raw.windows(8).any(|p| p == b"PA-SOAK-"));
                remote.lab_disconnect();
                self.next(Step::Offline);
            }
            Step::Offline if self.since.elapsed() > Duration::from_millis(1100) => {
                assert!(remote
                    .selected_source()
                    .is_some_and(|(id, _, on)| Some(id) == self.source && !on));
                remote.connect_now(ctx);
                self.next(Step::Rejoined);
            }
            Step::Rejoined => {
                let Some((id, n, true)) = remote.selected_source() else {
                    return true;
                };
                if n <= self.initial
                    || !remote.interactive_ready()
                    || !remote.supports_indexed_view()
                {
                    return true;
                }
                assert_eq!(self.source.as_ref(), Some(&id));
                let Some(v) = view else { return true };
                if !v
                    .viewport_provider
                    .as_ref()
                    .is_some_and(|p| p.is_remote_indexed() && p.through_id > self.initial)
                {
                    return true;
                }
                self.resumed = n;
                self.shot(ctx, "reconnected");
                self.next(Step::Growing);
            }
            Step::Growing => {
                let Some(v) = view else { return true };
                let Some(p) = v.viewport_provider.as_ref() else {
                    return true;
                };
                if self.stress {
                    if p.through_id < 500_000 {
                        return true;
                    }
                    self.crossed = Some((Instant::now(), p.through_id));
                    eprintln!("REMOTE_UI crossed={} view={:?}", p.through_id, v.view);
                    v.follow_latest();
                }
                v.apply_packet_filters(
                    PacketFilterSet::new(
                        FilterMode::All,
                        vec![FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::Protocol("UDP".into()),
                        }],
                    )
                    .unwrap(),
                );
                workbench_integration::sync_packet_filter(
                    ctx,
                    v.session_generation,
                    &v.packet_filters,
                );
                self.next(Step::Drag);
            }
            Step::Drag => {
                let Some(v) = view else { return true };
                let Some(p) = v.viewport_provider.as_ref() else {
                    return true;
                };
                let Some(rect) = topology_ui::lens::chart_rect(ctx) else {
                    return true;
                };
                if p.rows.is_empty()
                    || p.rows.iter().any(|r| r.protocol != "UDP")
                    || p.filter_error.is_some()
                {
                    return true;
                }
                let span = v.view.1 - v.view.0;
                let end = v.view.1.min(p.bounds.duration_seconds());
                let left = v.view.0.max(0.);
                if span <= 0. || end - left < 1.65 {
                    return true;
                }
                let width = if self.stress { 0.75 } else { 1.62 };
                let pos =
                    |t: f64| rect.lerp_inside(egui::vec2(((t - v.view.0) / span) as f32, 0.52));
                let a = pos(left + (end - left - width) * 0.5);
                let b = pos(left + (end - left + width) * 0.5);
                let press = |pos, pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                self.pointer.extend([
                    egui::Event::PointerMoved(a),
                    press(a, true),
                    egui::Event::PointerMoved(a.lerp(b, 0.5)),
                    egui::Event::PointerMoved(b),
                    press(b, false),
                ]);
                eprintln!(
                    "REMOTE_UI drag={a:?}→{b:?} view={:?} through={}",
                    v.view, p.through_id
                );
                self.next(Step::Confirm);
            }
            Step::Confirm => {
                let Some(v) = view else { return true };
                if v.selection.is_none() || v.selection_export_blocker().is_some() {
                    return true;
                }
                self.count_before = v.viewport_provider.as_ref().unwrap().through_id;
                if !self.out.join("range.ppm").exists() {
                    self.shot(ctx, "range");
                    return true;
                }
                self.click(ctx, Step::Pinned, |s, _| s == "导出选区…");
            }
            Step::Pinned => {
                let Some(v) = view else { return true };
                let Some(job) = v.pending_selection_export.as_ref() else {
                    return true;
                };
                if !matches!(job.source, SelectionExportSource::Paged(..)) {
                    return true;
                }
                self.exported = job.selection.count as u64;
                assert!(
                    self.exported > 512,
                    "expected multi-page export, got {}",
                    self.exported
                );
                if remote
                    .selected_source()
                    .is_none_or(|(_, n, _)| n <= self.count_before)
                {
                    return true;
                }
                self.shot(ctx, "export");
                let job = v.pending_selection_export.take().unwrap();
                v.start_selection_export(job, self.out.join("selected.pcapng"), ctx);
                self.next(Step::Exported);
            }
            Step::Exported => {
                let Some(v) = view else { return true };
                if v.selection_export_rx.is_some() {
                    return true;
                }
                let path = self.out.join("selected.pcapng");
                assert!(
                    path.is_file(),
                    "{} {:?}",
                    v.status,
                    v.selection_export_blocker()
                );
                let n = verify_stream(&path, None);
                assert_eq!(n, self.exported);
                eprintln!(
                    "REMOTE_UI exported={n} start_head={} end_head={}",
                    self.count_before,
                    remote.selected_source().unwrap().1
                );
                if self.stress {
                    self.next(Step::Exercise)
                } else {
                    self.click(ctx, Step::Seal, |s, p| s == "停止监听" && p.y < 65.);
                }
            }
            Step::Exercise => {
                let Some(v) = view else { return true };
                let Some((start, n)) = self.crossed else {
                    return true;
                };
                if let Some(last) = self.gesture_view.take() {
                    if v.view != last {
                        self.gestures += 1;
                    }
                }
                let provider = v.viewport_provider.as_ref().unwrap();
                let through = provider.through_id;
                // Check on the first visible frame of every newly adopted
                // snapshot, when a redundant recount would blank the label.
                if through != self.count_probe.0 {
                    self.count_probe.0 = through;
                    if let Some(count) = provider.local_packet_count() {
                        assert_eq!(count, self.exported, "fixed selection changed");
                        self.count_probe.1 += 1;
                    } else {
                        self.count_probe.2 += 1;
                    }
                }
                if start.elapsed() > Duration::from_secs(64) && through > n && self.gestures >= 40 {
                    eprintln!(
                        "REMOTE_UI growth elapsed_s={:.3} from={n} through={through} gestures={}",
                        start.elapsed().as_secs_f64(),
                        self.gestures
                    );
                    eprintln!(
                        "REMOTE_UI fixed_count confirmed={} pending={} proof={:?}",
                        self.count_probe.1,
                        self.count_probe.2,
                        remote.selected_ordered_after()
                    );
                    self.shot(ctx, "growth");
                    self.click(ctx, Step::Seal, |s, p| s == "停止监听" && p.y < 65.);
                    return true;
                }
                if self.gestures >= 96 {
                    return true;
                }
                let Some(rect) = topology_ui::lens::chart_rect(ctx) else {
                    return true;
                };
                self.gesture_view = Some(v.view);
                let at = rect.lerp_inside(egui::vec2(0.52, 0.48));
                let dx = match self.gestures % 8 {
                    2 | 3 => 24.0,
                    6 | 7 => -24.0,
                    _ => 0.,
                };
                let event = if dx != 0. {
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: egui::vec2(dx, 0.),
                        modifiers: egui::Modifiers::NONE,
                    }
                } else {
                    egui::Event::Zoom(if self.gestures % 8 < 4 {
                        1.07
                    } else {
                        1. / 1.07
                    })
                };
                self.pointer.extend([egui::Event::PointerMoved(at), event]);
            }
            Step::Seal if remote.selected_source_state() == Some("stopped") => {
                let (id, n, ok) = remote.selected_source().unwrap();
                assert!(ok && Some(id) == self.source && n >= self.resumed);
                self.sealed = n;
                self.shot(ctx, "stopped");
                self.next(Step::Copy);
            }
            Step::Copy => {
                let path = self.out.join("download.pcap");
                if !remote.lab_copy(ctx, &path) {
                    return true;
                }
                let total = verify_stream(&path, Some((self.ordinal, &self.raw)));
                assert_eq!(total, self.sealed);
                self.click(ctx, Step::Replay, |s, p| s == "本机" && p.y < 60.);
            }
            Step::Replay if !remote.open => {
                let local = &mut shared.local;
                local.local_paged_override = Some(true);
                local.start_open(self.out.join("download.pcap"), OpenKind::Capture, ctx);
                self.next(Step::Done);
            }
            Step::Done if !remote.open => {
                let app = &shared.local;
                let Some(p) = &app.viewport_provider else {
                    return true;
                };
                if !p.is_local() || p.through_id != self.sealed || app.paged_map.current().is_none()
                {
                    return true;
                }
                if !self.out.join("replayed.ppm").exists() {
                    self.shot(ctx, "replayed");
                    return true;
                }
                eprintln!(
                    "REMOTE_UI passed initial={} resumed={} sealed={} frame={} bytes={}",
                    self.initial,
                    self.resumed,
                    self.sealed,
                    self.ordinal,
                    self.raw.len()
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return false;
            }
            _ => {}
        }
        true
    }
}

fn verify_stream(path: &std::path::Path, selected: Option<(u64, &[u8])>) -> u64 {
    use std::{fs::File, io::BufReader};
    let file = File::open(path).unwrap();
    let mut stream = protocol_analyzer_core::FileCaptureStream::new(BufReader::new(file)).unwrap();
    let mut total = 0;
    while let Some(f) = stream.next_frame().unwrap() {
        total += 1;
        if let Some((ordinal, raw)) = selected {
            if ordinal == total {
                assert_eq!(&f.observation.data[..], raw)
            }
        }
        assert!(f.observation.data.windows(8).any(|w| w == b"PA-SOAK-"));
    }
    if let Some((ordinal, _)) = selected {
        assert!(ordinal > 0 && ordinal <= total)
    }
    total
}
