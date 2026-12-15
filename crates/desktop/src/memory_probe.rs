//! Opt-in, process-local measurement harness. Normal launches do not use it.
use super::*;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WARMUP: Duration = Duration::from_secs(3);
const STEADY: Duration = Duration::from_secs(20);
const OPEN_TIMEOUT: Duration = Duration::from_secs(180);
const READY_TIMEOUT: Duration = Duration::from_secs(120);
fn loaded_frames(app:&Analyzer)->usize{
    app.viewport_provider.as_ref().filter(|p|p.is_local()).map_or(app.session.packets.len(),|p|p.through_id as usize)
}
const NO_CONTENT_ID: &str = "memory-probe-no-workspace-content";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Empty,
    Idle,
    Loaded,
    Displayed,
    Topology,
}
impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Idle=>"idle",
            Self::Loaded => "loaded",
            Self::Displayed => "displayed",
            Self::Topology => "topology",
        }
    }
    fn drawing(self) -> &'static str {
        match self {
            Self::Empty | Self::Loaded => "blank-workspace",
            Self::Idle=>"workbench",
            Self::Displayed => "timeline+packet-list",
            Self::Topology => "timeline+topology",
        }
    }
}

pub(super) struct Probe {
    mode: Mode,
    fixture: PathBuf,
    expected:usize,
    started: Instant,
    loaded_at: Option<Instant>,
    ready_at: Option<Instant>,
    display_configured: bool,
    painted_frames: u32,
    failed: bool,
    exercise:Option<interaction_probe::Exercise>,
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_millis())
}

impl Probe {
    pub(super) fn from_env() -> Result<Option<Self>, String> {
        let Some(mode) = std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE") else {
            return Ok(None);
        };
        let mode = match mode.to_str() {
            Some("empty") => Mode::Empty,
            Some("idle")=>Mode::Idle,
            Some("loaded") => Mode::Loaded,
            Some("displayed") => Mode::Displayed,
            Some("topology") => Mode::Topology,
            _ => return Err("invalid memory probe mode".into()),
        };
        let fixture = PathBuf::from(
            std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_FIXTURE")
                .ok_or("memory probe fixture path is required")?,
        );
        if !fixture.is_absolute() {
            return Err("memory probe fixture path must be absolute".into());
        }
        if std::env::args_os().nth(1).is_some() {
            return Err("memory probe does not accept command-line input paths".into());
        }
        for name in [
            "PROTOCOL_ANALYZER_PROBE_PPM",
            "PROTOCOL_ANALYZER_NATIVE_PROBE",
            "PROTOCOL_ANALYZER_PROBE_REMOTE",
            "PROTOCOL_ANALYZER_PROBE_DETAIL",
            "PROTOCOL_ANALYZER_PROBE_NARROW",
            "PROTOCOL_ANALYZER_PROBE_FIXTURE",
            "PROTOCOL_ANALYZER_PROBE_SCALE",
            "PROTOCOL_ANALYZER_PROBE_DENIED",
            "PROTOCOL_ANALYZER_PROBE_COMPARISON",
            "PROTOCOL_ANALYZER_PROBE_JOURNEY",
            "PROTOCOL_ANALYZER_PROBE_DRAWER",
            "PROTOCOL_ANALYZER_PROBE_SETTINGS",
        ] {
            if std::env::var_os(name).is_some() {
                return Err(format!("memory probe cannot be combined with {name}"));
            }
        }
        Ok(Some(Self {
            mode,
            fixture,
            expected:match std::env::var("PROTOCOL_ANALYZER_PROBE_MEMORY_FRAMES"){
                Ok(v)=>v.parse::<usize>().ok().filter(|v|*v>0).ok_or("invalid fixture count")?,
                Err(_)=>500_000,
            },
            started: Instant::now(),
            loaded_at: None,
            ready_at: None,
            display_configured: false,
            painted_frames: 0,
            failed: false,
            exercise:(mode==Mode::Topology && std::env::var_os("PROTOCOL_ANALYZER_PROBE_INTERACTIONS").as_deref()==Some(std::ffi::OsStr::new("1"))).then(Default::default),
        }))
    }
    pub(super) fn start(&mut self, app: &mut Analyzer, ctx: &egui::Context) {
        // Keep the same user preferences but do not persist changes during a probe.
        ctx.data_mut(|data| {
            let id = egui::Id::new("workbench-preferences");
            if let Some(mut state) = data.get_temp::<WorkbenchPreferenceState>(id) {
                state.writable = false;
                data.insert_temp(id, state);
            }
            data.insert_temp(egui::Id::new(NO_CONTENT_ID), matches!(self.mode,Mode::Empty|Mode::Loaded));
        });
        if self.mode == Mode::Idle {
            // Exercise normal startup, including interface selection, toolbars and
            // empty state. A blank render surface is a different control group.
            self.loaded_at=Some(Instant::now());
            eprintln!("MEMORY_PROBE_BEGIN mode=idle unix_ms={}",unix_ms());
            eprintln!("MEMORY_PROBE_LOADED mode=idle frames=0 elapsed_ms={} unix_ms={}", self.started.elapsed().as_millis(),unix_ms());
            return;
        }
        let metadata = protocol_analyzer_core::SourceMetadata {
            backend: "empty workbench".into(),
            interface: None,
            clock: None,
        };
        match Session::new_live(metadata) {
            Ok(session) => app.load_source(
                session,
                "空工作台".into(),
                ViewedSource::Example("空工作台"),
            ),
            Err(error) => {
                self.fail(ctx, &format!("cannot create empty session: {error}"));
                return;
            }
        }
        eprintln!(
            "MEMORY_PROBE_BEGIN mode={} unix_ms={}",
            self.mode.name(),
            unix_ms()
        );
        if self.mode == Mode::Empty {
            self.loaded_at = Some(Instant::now());
            eprintln!(
                "MEMORY_PROBE_LOADED mode=empty frames=0 elapsed_ms={} unix_ms={}",
                self.started.elapsed().as_millis(),
                unix_ms()
            );
        } else {
            app.start_open(self.fixture.clone(), OpenKind::Capture, ctx);
        }
    }
    pub(super) fn inject(&mut self,app:&Analyzer,ctx:&egui::Context,input:&mut egui::RawInput){
        if let Some(exercise)=self.exercise.as_mut(){exercise.inject(app,ctx,input);}
    }
    pub(super) fn before_update(&mut self, app: &mut Analyzer, ctx: &egui::Context) {
        if let Some(exercise)=self.exercise.as_mut(){exercise.before(app,ctx);}

        if self.failed {
            return;
        }
        if matches!(self.mode,Mode::Displayed|Mode::Topology) && self.loaded_at.is_some() && !self.display_configured {
            app.switch_main_view(ctx,if self.mode==Mode::Displayed{MainView::Packets}else{MainView::Topology});
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new(("workbench-initial-page", app.session_generation)),
                    true,
                )
            });
            self.display_configured = true;
        }
    }
    pub(super) fn after_update(&mut self, app: &Analyzer, ctx: &egui::Context) {
        if self.failed {
            return;
        }
        if self.started.elapsed() >= OPEN_TIMEOUT && self.loaded_at.is_none() {
            self.fail(ctx, "opening fixture timed out");
            return;
        }
        if self.loaded_at.is_none() && app.open_rx.is_none() {
            if app.open_issue.is_some()
                || !matches!(&app.viewed_source, ViewedSource::File(path) if path == &self.fixture)
            {
                self.fail(ctx, "fixture opening failed or was superseded");
                return;
            }
            if loaded_frames(app) != self.expected {
                self.fail(
                    ctx,
                    &format!(
                        "fixture frame count mismatch: expected {}, received {}",self.expected,
                        loaded_frames(app)
                    ),
                );
                return;
            }
            self.loaded_at = Some(Instant::now());
            eprintln!(
                "MEMORY_PROBE_LOADED mode={} frames={} elapsed_ms={} unix_ms={}",
                self.mode.name(),
                loaded_frames(app),
                self.started.elapsed().as_millis(),
                unix_ms()
            );
        }
        if let Some(loaded_at) = self.loaded_at {
            if self.ready_at.is_none() && loaded_at.elapsed() >= READY_TIMEOUT {
                self.fail(ctx, "workbench did not reach the requested drawing state");
                return;
            }
            let expected = if matches!(self.mode,Mode::Empty|Mode::Idle) {
                0
            } else {
                self.expected
            };
            if loaded_frames(app) != expected {
                self.fail(ctx, "workbench session changed during measurement");
                return;
            }
            let viewport = ctx.input(|input| input.viewport().inner_rect);
            let display_ready =match self.mode{
                Mode::Empty|Mode::Loaded|Mode::Idle=>true,
                Mode::Displayed=>self.display_configured&&app.main_view==MainView::Packets&&
                    app.viewport_provider.as_ref().map_or_else(||app.filtered_len()>0&&!app.packet_query_pending(),|p|p.viewport.is_some()&&!p.rows.is_empty()&&!p.rows_pending()),
                Mode::Topology=>self.display_configured&&app.main_view==MainView::Topology&&
                    app.viewport_provider.as_ref().map_or_else(||app.topology_cache.as_ref().is_some_and(|c|c.graph.total_frames>0),|p|p.viewport.is_some()&&app.paged_map.current().is_some_and(|g|g.total_frames>0)),
            };
            if viewport.is_some_and(|rect| rect.is_positive()) && display_ready {
                self.painted_frames = self.painted_frames.saturating_add(1);
            }
            if self.ready_at.is_none() && loaded_at.elapsed() >= WARMUP && self.painted_frames >= 3
            {
                let rect = viewport.expect("positive viewport checked");
                let atlas=ctx.fonts(|f|f.font_image_size());
                eprintln!("MEMORY_PROBE_ATLAS {}x{}",atlas[0],atlas[1]);
                if std::env::var_os("PROTOCOL_ANALYZER_PROBE_TRIM_MALLOC").as_deref()
                    == Some(std::ffi::OsStr::new("1"))
                {
                    diagnostic_trim_malloc(self.mode);
                }
                if let Some(p)=&app.viewport_provider{
                    let (nodes,edges,frames)=app.paged_map.current().map_or((0,0,0),|g|(g.left_nodes.len()+g.right_nodes.len(),g.edges.len(),g.total_frames));
                    eprintln!("MEMORY_PROBE_CONTENT paged=true page_rows={} nodes={nodes} edges={edges} map_frames={frames}",p.rows.len());
                }
                self.ready_at = Some(Instant::now());
                eprintln!("MEMORY_PROBE_READY mode={} frames={} drawing={} viewport_points={:.1}x{:.1} pixels_per_point={:.3} elapsed_ms={} steady_ms={} unix_ms={}",
                    self.mode.name(), loaded_frames(app), self.mode.drawing(), rect.width(), rect.height(), ctx.pixels_per_point(),
                    self.started.elapsed().as_millis(), STEADY.as_millis(), unix_ms());
            }
        }
        if self.ready_at.is_some(){
            if let Some(exercise)=self.exercise.as_mut(){
                match exercise.after(app,ctx){
                    Ok(false)=>return,
                    Ok(true)=>{
                        self.exercise=None;
                        self.ready_at=Some(Instant::now());
                        eprintln!("INTERACTION completed");
                    }
                    Err(error)=>{self.fail(ctx,error);return;}
                }
            }
        }
        if self.ready_at.is_some_and(|ready| ready.elapsed() >= STEADY) {
            eprintln!(
                "MEMORY_PROBE_DONE mode={} elapsed_ms={} unix_ms={}",
                self.mode.name(),
                self.started.elapsed().as_millis(),
                unix_ms()
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if let Some(ready)=self.ready_at {
            // An otherwise idle workbench should not be forced to animate by
            // its own benchmark. Only ask for a final shutdown notification.
            ctx.request_repaint_after(STEADY.saturating_sub(ready.elapsed()));
        } else {
            request_paced_repaint(ctx, 100);
        }
    }
    fn fail(&mut self, ctx: &egui::Context, reason: &str) {
        self.failed = true;
        eprintln!(
            "MEMORY_PROBE_ERROR mode={} reason={reason}",
            self.mode.name()
        );
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

// Diagnostic only: compare the same probe with and without one best-effort
// release of unused malloc pages. This is not used during normal operation.
#[cfg(target_os = "macos")]
fn diagnostic_trim_malloc(mode: Mode) {
    unsafe extern "C" {
        fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
    }
    let start = Instant::now();
    // The macOS SDK documents NULL as all zones and zero as maximal relief.
    let released = unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) };
    eprintln!(
        "MEMORY_PROBE_TRIM mode={} released_bytes={} elapsed_us={} unix_ms={}",
        mode.name(),
        released,
        start.elapsed().as_micros(),
        unix_ms()
    );
}

#[cfg(not(target_os = "macos"))]
fn diagnostic_trim_malloc(mode: Mode) {
    eprintln!(
        "MEMORY_PROBE_TRIM mode={} unsupported=true unix_ms={}",
        mode.name(),
        unix_ms()
    );
}

pub(super) fn suppress_workspace_content(ctx: &egui::Context) -> bool {
    ctx.data(|data| data.get_temp::<bool>(egui::Id::new(NO_CONTENT_ID)))
        .unwrap_or(false)
}

#[cfg(target_os="macos")]
pub(super) fn render_surface(frame: &eframe::Frame) {
    use raw_window_handle::{RawWindowHandle,HasWindowHandle};
    use objc2::{msg_send, runtime::AnyObject};
    let Ok(handle)=frame.window_handle()else{return};
    let RawWindowHandle::AppKit(raw)=handle.as_raw()else{return};
    let Some(_)=objc2::MainThreadMarker::new()else{return};
    // SAFETY: read the NSView's Core Animation layer tree only on the
    // drawing thread. No object pointer escapes its owning callback.
    unsafe fn inspect(layer:*mut AnyObject, depth:u8) {
        if layer.is_null() || depth>3{return}
        let metal:bool=unsafe{msg_send![layer,respondsToSelector:objc2::sel!(maximumDrawableCount)]};
        if metal {
            let buffers:usize=unsafe{msg_send![layer,maximumDrawableCount]};
            let size:objc2_foundation::NSSize=unsafe{msg_send![layer,drawableSize]};
            let only:bool=unsafe{msg_send![layer,framebufferOnly]};
            eprintln!("MEMORY_PROBE_SURFACE max_drawables={buffers} width={} height={} framebuffer_only={only}",size.width,size.height);
        }
        let children:*mut AnyObject=unsafe{msg_send![layer,sublayers]};
        if !children.is_null(){
            let count:usize=unsafe{msg_send![children,count]};
            for i in 0..count.min(12) {
                let next:*mut AnyObject=unsafe{msg_send![children,objectAtIndex:i]};
                unsafe{inspect(next,depth+1)};
            }
        }
    }
    let view=raw.ns_view.cast::<AnyObject>().as_ptr();
    unsafe { inspect(msg_send![view,layer],0); }
}
