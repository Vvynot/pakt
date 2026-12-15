//! macOS lifetime split. The menu owns the unprivileged recording controller
//! and the only temporary-file lease. Each workbench is a disposable reader.
mod library;
mod menu;
mod transport;
mod viewer;
mod worker;
use crate::{platform::CapturePhase, remote::feed::SourceId};
use protocol_analyzer_paged_history::workbench::SectionBounds;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
pub(crate) use viewer::Client;
#[cfg(test)]
pub(crate) use viewer::TestParent;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MenuBarStyle {
    IconOnly,
    #[default]
    TotalRate,
    DualRate,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Location {
    pub scratch: PathBuf,
    pub original: PathBuf,
    pub dir_id: (u64, u64),
    pub file_id: (u64, u64),
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Publication {
    location: Location,
    frames: u64,
    bytes: u64,
    sections: Vec<SectionBounds>,
    sealed: bool,
    #[serde(default)]
    recent: Vec<protocol_analyzer_paged_history::active::BatchFloor>,
    #[serde(default)]
    tail_rows: Vec<crate::live_tail::LiveTailRow>,
}
/// Transient UI state bound to the current recording. Nothing here is
/// published to the recording or to a new session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) enum SavedScope {
    All,
    Lane(usize),
    Process(Option<crate::source::AppKey>),
    ProcessName(String),
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SavedLane {
    pub name: Option<String>,
    pub rule: serde_json::Value,
    pub visible: bool,
    pub connection: bool,
    #[serde(default = "default_true")]
    pub pin_to_status_bar: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Resume {
    pub view: (f64, f64),
    pub selection: Option<(f64, f64)>,
    pub follow: bool,
    pub section: u32,
    pub page: String,
    pub filter: serde_json::Value,
    pub search: String,
    pub lanes: Vec<SavedLane>,
    pub scope: SavedScope,
    pub expanded: bool,
    pub previous_view: Option<(f64, f64)>,
    pub comparison: bool,
    pub baseline: Option<(i128, i128)>,
    pub dimension: protocol_analyzer_paged_history::comparison::Dimension,
    pub replay: bool,
    pub playhead: f64,
    pub step: Option<(i128, u64)>,
    pub field: Option<(usize, usize)>,
    pub inspector: bool,
    #[serde(default)]
    pub filter_panel_open: bool,
    #[serde(default)]
    pub inspector_embedded: bool,
    #[serde(default)]
    pub timeline_bytes_mode: bool,
    pub show_all: bool,
    pub focus: Option<u64>,
    pub origin: u64,
}
#[derive(Debug, Serialize, Deserialize)]
enum Command {
    Start {
        interface: String,
        filter: String,
        request: u64,
        folder: Option<PathBuf>,
    },
    Stop {
        save: bool,
        #[serde(default)]
        op: u64,
    },
    Preferences {
        speed: bool,
        #[serde(default)]
        style: Option<MenuBarStyle>,
        #[serde(default = "default_true")]
        show_menu_bar: bool,
        reserve_gib: u8,
        #[serde(default)]
        ack_style_seq: u64,
    },
    Suspend {
        state: Option<Resume>,
        ticket: u64,
    },
    Mark,
    MarkAt {
        session: String,
        ns: u64,
        #[serde(default)]
        op: u64,
    },
    RemoveMark {
        session: String,
        ns: u64,
        #[serde(default)]
        op: u64,
    },
    ClearMarks {
        session: String,
        #[serde(default)]
        op: u64,
    },
    Front,
    Quit,
    Forget {
        session: String,
        ticket: u64,
    },
    CopySaved {
        session: String,
        frames: u64,
        bytes: u64,
        path: PathBuf,
    },
    ReleasePrevious {
        session: String,
    },
    SyncWatches {
        watches: Vec<crate::live_telemetry::WatchRule>,
        #[serde(default)]
        ack_unpin_seq: u64,
        #[serde(default)]
        ack_pin_seq: u64,
    },
}
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    #[default]
    Idle,
    Request,
    Live,
    Stopping,
    Saving,
}
impl From<CapturePhase> for Phase {
    fn from(v: CapturePhase) -> Self {
        match v {
            CapturePhase::Idle => Self::Idle,
            CapturePhase::Starting => Self::Request,
            CapturePhase::Capturing => Self::Live,
            CapturePhase::Stopping => Self::Stopping,
        }
    }
}
impl From<Phase> for CapturePhase {
    fn from(v: Phase) -> Self {
        match v {
            Phase::Idle => Self::Idle,
            Phase::Live => Self::Capturing,
            Phase::Request => Self::Starting,
            Phase::Stopping | Phase::Saving => Self::Stopping,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
struct Snapshot {
    session: String,
    interface: String,
    request: u64,
    phase: Phase,
    publication: Option<Publication>,
    #[serde(default)]
    kernel_dropped: Option<u64>,
    markers: Vec<u64>,
    #[serde(default)]
    marker_ack: u64,
    #[serde(default)]
    stop_ack: u64,
    failed: Option<String>,
    saved: Option<PathBuf>,
    save_error: Option<String>,
    warn: Option<String>,
    suspended: u64,
    forgotten: u64,
    resume: Option<Resume>,
    front: u64,
    minute: u64,
    #[serde(default)]
    pub(super) open_page: Option<String>,
    #[serde(default)]
    pub(super) open_page_seq: u64,
    #[serde(default)]
    pub(super) open_file: Option<String>,
    #[serde(default)]
    pub(super) open_file_seq: u64,
    #[serde(default)]
    pub(super) focus_watch_rule: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) focus_watch_seq: u64,
    #[serde(default)]
    pub(super) unpinned_watch_ids: Vec<String>,
    #[serde(default)]
    pub(super) unpin_watch_seq: u64,
    #[serde(default)]
    pub(super) menu_pinned_rules: Vec<crate::live_telemetry::WatchRule>,
    #[serde(default)]
    pub(super) pin_watch_seq: u64,
    #[serde(default)]
    pub(super) style: Option<MenuBarStyle>,
    #[serde(default)]
    pub(super) style_seq: u64,
    quit: u64,
}
impl Snapshot {
    fn id(&self) -> SourceId {
        SourceId {
            host: String::new(),
            profile: crate::local_viewport::PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: self.session.clone(),
            interface: self.interface.clone(),
        }
    }
}
fn default_true() -> bool {
    true
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default()
}

pub(crate) fn entry() -> bool {
    if transport::in_viewer() || cfg!(test) {
        return false;
    }
    // Never let diagnostic/handoff or worker modes create another GUI.
    let mut args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|s| s == "--menu") {
        args.remove(0);
    } else {
        if args.iter().any(|s| s.to_string_lossy().starts_with("--"))
            || std::env::vars_os().any(|(k, _)| {
                let key = k.to_string_lossy();
                key.starts_with("PROTOCOL_ANALYZER_PROBE")
                    || key.starts_with("PROTOCOL_ANALYZER_MEMORY")
                    || key.contains("JOURNEY_")
                    || key.contains("PROTOCOL_ANALYZER_QA")
            })
            || !std::env::current_exe()
                .is_ok_and(|p| p.parent().is_some_and(|p| p.ends_with("Contents/MacOS")))
        {
            return false;
        }
    }
    if let Err(e) = menu::run(args) {
        eprintln!("无法创建菜单栏，继续使用独立工作台。{e}");
        return false;
    }
    true
}
