//! Bounded, on-demand remote workbench. SSH carries only a fixed bridge command;
//! all user-supplied values travel inside the JSON protocol.
use eframe::egui;
use serde_json::{json, Value};
use std::{
    sync::{mpsc, Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.starts_with('-')
        && host.bytes().any(|c| c.is_ascii_alphanumeric())
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-@:".contains(&c))
}

pub mod config;
mod download;
pub mod feed;
#[cfg(test)]
mod indexed_test;
pub mod range_view;
mod save_dialog;
pub mod shared_view;
mod transport;
mod view;
mod header;
mod window_close;

use download::{Download, Progress, SaveTarget};
use transport::{Client, Error, Profile, Reply, ServiceAction};

const POLL_INTERVAL: Duration = Duration::from_secs(3);
const RUNNING_POLL_INTERVAL: Duration = Duration::from_millis(180);
const STOPPING_POLL_INTERVAL: Duration = Duration::from_millis(250);
const STALE_INTERVAL: Duration = Duration::from_secs(10);
const PAGE_LIMIT: u64 = 128;
const ON_DEMAND_HEADER_BYTES: usize = 160;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowNav {
    First,
    #[cfg(test)]
    Previous,
    #[cfg(test)]
    Next,
    Latest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Hello,
    ServiceStart,
    ServiceRestart,
    HostInterfaces,
    Interfaces,
    Sessions { append: bool },
    Start,
    Status,
    Stop,
    Rows(RowNav),
    Segments,
    Download,
}

impl Op {
    fn wire(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::ServiceStart => "service_start",
            Self::ServiceRestart => "service_restart",
            Self::HostInterfaces => "host_interfaces",
            Self::Interfaces => "interfaces",
            Self::Sessions { .. } => "sessions",
            Self::Start => "start",
            Self::Status => "status",
            Self::Stop => "stop",
            Self::Rows(_) => "rows",
            Self::Segments => "segments",
            Self::Download => "export_chunk",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Link {
    #[default]
    Disconnected,
    Connecting,
    Available,
    Lost,
}

#[cfg(test)]
type FixtureBridge = fn(&str, Value) -> Reply;

struct Pending {
    op: Op,
    args: Value,
    rx: mpsc::Receiver<Reply>,
}

#[derive(Clone, Debug)]
enum QueuedAction {
    Request(Op, Value),
    Stop(window_close::RecordingKey),
    RefreshSessions,
    BeginListening,
    ChangeService(ServiceAction),
    QueryRows(RowNav),
}

#[derive(Default)]
struct RowPage {
    rows: Vec<Value>,
    signature: String,
    snapshot: Option<String>,
    next: Option<String>,
    cursor: Option<String>,
    #[cfg(test)]
    previous: Vec<Option<String>>,
    latest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteCaptureStats {
    pub kernel_dropped: Option<u64>,
    pub queue_dropped: Option<u64>,
    pub peak_queued_frames: Option<u64>,
    pub truncated: Option<u64>,
    pub observed_uncommitted: Option<u64>,
    pub stop_reason: Option<String>,
}

struct DetailRequest {
    source: feed::SourceId,
    packet_id: u64,
    ctx: egui::Context,
}

struct DetailSlot {
    latest: Option<DetailRequest>,
    stop: bool,
}

struct DetailFetcher {
    host: String,
    profile: Profile,
    slot: Arc<(Mutex<DetailSlot>, Condvar)>,
    results: mpsc::Receiver<(feed::SourceId, u64, Result<Vec<u8>, String>)>,
}

impl DetailFetcher {
    fn start(
        host: String,
        profile: Profile,
        #[cfg(test)] fixture: Option<Arc<dyn Fn(Value) -> Reply + Send + Sync>>,
    ) -> Result<Self, String> {
        let slot = Arc::new((
            Mutex::new(DetailSlot {
                latest: None,
                stop: false,
            }),
            Condvar::new(),
        ));
        let worker_slot = Arc::clone(&slot);
        let worker_host = host.clone();
        let (results_tx, results) = mpsc::channel();
        thread::Builder::new()
            .name("remote-detail-fetch".into())
            .spawn(move || {
                run_detail_fetcher(
                    worker_host,
                    profile,
                    worker_slot,
                    results_tx,
                    #[cfg(test)]
                    fixture,
                );
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            host,
            profile,
            slot,
            results,
        })
    }

    fn request(&self, source: feed::SourceId, packet_id: u64, ctx: egui::Context) {
        let (lock, cvar) = &*self.slot;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.stop {
            return;
        }
        guard.latest = Some(DetailRequest {
            source,
            packet_id,
            ctx,
        });
        cvar.notify_one();
    }
}

impl Drop for DetailFetcher {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.slot;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.stop = true;
        guard.latest = None;
        cvar.notify_one();
    }
}

fn parse_full_packet_reply(reply: &Value) -> Result<Vec<u8>, String> {
    if let Some(b64) = reply.get("raw_b64").and_then(Value::as_str) {
        return feed::decode_b64(b64);
    }
    if let Some(hex) = reply.get("raw_hex").and_then(Value::as_str) {
        return feed::decode_hex(hex);
    }
    Err("远端完整帧载荷缺失".into())
}

fn run_detail_fetcher(
    host: String,
    profile: Profile,
    slot: Arc<(Mutex<DetailSlot>, Condvar)>,
    results_tx: mpsc::Sender<(feed::SourceId, u64, Result<Vec<u8>, String>)>,
    #[cfg(test)] fixture: Option<Arc<dyn Fn(Value) -> Reply + Send + Sync>>,
) {
    let mut client: Option<Client> = None;
    loop {
        let req = {
            let (lock, cvar) = &*slot;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if guard.stop {
                    return;
                }
                if let Some(req) = guard.latest.take() {
                    break req;
                }
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
        };
        let mut payload = json!({
            "v": 1,
            "id": "detail",
            "op": "packet",
            "session_id": req.source.session,
            "packet_id": req.packet_id.to_string(),
        });

        if let Some(token) = &req.source.generation {
            payload["op"] = json!("packet_at_v2");
            payload["through_id"] = json!(req.packet_id.to_string());
            payload["generation"] = json!(token);
        }
        let decode = |value: &Value| {
            if req
                .source
                .generation
                .as_deref()
                .is_some_and(|g| value["generation"].as_str() != Some(g))
            {
                return Err("远端录制身份不匹配".into());
            }
            parse_full_packet_reply(value)
        };
        let mut busy_retries = 0u8;
        let outcome = loop {
            #[cfg(test)]
            if let Some(ref handler) = fixture {
                let reply = handler(payload.clone());
                break match reply {
                    Ok(value) => decode(&value),
                    Err(error) => Err(error.to_string()),
                };
            }

            if client.is_none() {
                match Client::new(host.clone(), profile) {
                    Ok(c) => client = Some(c),
                    Err(error) => break Err(error.to_string()),
                }
            }
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            if let Err(error) = client.as_ref().expect("client initialized").submit(
                payload.clone(),
                reply_tx,
                || {},
            ) {
                client = None;
                break Err(error.to_string());
            }
            let reply = loop {
                let stopped = {
                    let (lock, _) = &*slot;
                    lock.lock().unwrap_or_else(|e| e.into_inner()).stop
                };
                if stopped {
                    return;
                }
                match reply_rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(reply) => break reply,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        client = None;
                        break Err(Error::Transport("远端详情读取线程已退出".into()));
                    }
                }
            };
            match reply {
                Ok(value) => break decode(&value),
                Err(Error::Remote { code, .. }) if code == "busy" && busy_retries < 4 => {
                    busy_retries += 1;
                    let (lock, cvar) = &*slot;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let (guard, _) = cvar
                        .wait_timeout(guard, Duration::from_millis(40))
                        .unwrap_or_else(|e| e.into_inner());
                    if guard.stop {
                        return;
                    }
                    if guard.latest.is_some() {
                        break Err(String::new());
                    }
                    continue;
                }
                Err(error) => {
                    if matches!(error, Error::Transport(_)) {
                        client = None;
                    }
                    break Err(error.to_string());
                }
            }
        };

        let (stopped, superseded) = {
            let (lock, _) = &*slot;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            (guard.stop, guard.latest.is_some())
        };
        if stopped {
            return;
        }
        if superseded && matches!(&outcome, Err(msg) if msg.is_empty()) {
            continue;
        }
        let _ = results_tx.send((req.source, req.packet_id, outcome));
        req.ctx.request_repaint();
    }
}

pub struct Remote {
    pub open: bool,
    entered: bool,
    close_check: Option<window_close::CloseCheck>,
    close_cancelled: bool,
    host: String,
    source: String,
    server: String,
    max_frames: usize,
    frames_b64: bool,
    export_b64: bool,
    frames_head: bool,
    on_demand_mode: bool,
    range_view_version: u64,
    workbench_query: bool,
    workbench_compare: bool,
    workbench_review: bool,
    workbench_binding: bool,
    workbench_vlan: bool,
    workbench_lanes: bool,
    workbench_export: bool,
    range_bucket_protocols: bool,
    packet_snapshot: bool,
    session_generation_capable: bool,
    link: Link,
    last_rx: Option<Instant>,
    client: Option<Client>,
    detail_fetcher: Option<DetailFetcher>,
    #[cfg(test)]
    fixture_bridge: Option<FixtureBridge>,
    #[cfg(test)]
    range_fixture: Option<std::sync::Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
    #[cfg(test)]
    detail_fixture: Option<Arc<dyn Fn(Value) -> Reply + Send + Sync>>,
    store: config::RemoteConfigStore,
    config: config::RemoteConfig,
    pub(crate) live_tail_frames: u64,
    request_seq: u64,
    pending_seq: u64,
    pending: Option<Pending>,
    queued_user_op: Option<QueuedAction>,
    error: Option<(Op, String)>,
    notice: Option<String>,
    profile: Profile,
    one_click: bool,
    one_click_booted: bool,
    one_click_pages: usize,
    interfaces: Vec<Value>,
    missing_net_raw: bool,
    interface: String,
    sessions: Vec<Value>,
    sessions_next: Option<String>,
    session: String,
    status: Value,
    recording: Value,
    recording_checked: Option<Instant>,
    idle_checked: Option<Instant>,
    discovery: bool,
    verify: std::collections::VecDeque<String>,
    pending_start: Option<(String, String)>,
    last_poll: Instant,
    page: RowPage,
    packet: Value,
    save_dialog: Option<save_dialog::SaveDialog>,
    archive: download::Archive,
    save_intent: Option<SaveTarget>,
    download: Option<Progress>,
    field: Option<usize>,
    filter_protocol: String,
    source_ip: String,
    destination_ip: String,
    source_mac: String,
    destination_mac: String,
    row_start: String,
    row_end: String,
    relative_start: String,
    relative_end: String,
    follow_rows: bool,
}

impl Default for Remote {
    fn default() -> Self {
        let default_config = config::RemoteConfig {
            host: "remote-host".into(),
            auto_connect: true,
            ..config::RemoteConfig::default()
        };
        let store = config::RemoteConfigStore::from_single(default_config.clone());
        Self {
            open: false,
            entered: false,
            close_check: None,
            close_cancelled: false,
            host: "remote-host".into(),
            source: String::new(),
            server: String::new(),
            max_frames: 7,
            frames_b64: false,
            export_b64: false,
            frames_head: false,
            on_demand_mode: true,
            range_view_version: 0,
            workbench_query: false,
            workbench_compare: false,
            workbench_review: false,
            workbench_binding: false,
            workbench_vlan: false,
            workbench_lanes: false,
            workbench_export: false,
            range_bucket_protocols: false,
            packet_snapshot: false,
            session_generation_capable: false,
            link: Link::Disconnected,
            last_rx: None,
            client: None,
            detail_fetcher: None,
            #[cfg(test)]
            fixture_bridge: None,
            #[cfg(test)]
            range_fixture: None,
            #[cfg(test)]
            detail_fixture: None,
            store,
            live_tail_frames: default_config.live_tail_frames,
            config: default_config,
            request_seq: 0,
            pending_seq: 0,
            pending: None,
            queued_user_op: None,
            error: None,
            notice: None,
            profile: transport::initial_profile(),
            one_click: false,
            one_click_booted: false,
            one_click_pages: 0,
            interfaces: Vec::new(),
            missing_net_raw: false,
            interface: String::new(),
            sessions: Vec::new(),
            sessions_next: None,
            session: String::new(),
            status: Value::Null,
            recording: Value::Null,
            recording_checked: None,
            idle_checked: None,
            discovery: false,
            verify: Default::default(),
            pending_start: None,
            last_poll: Instant::now(),
            page: RowPage::default(),
            packet: Value::Null,
            save_dialog: None,
            archive: Default::default(),
            save_intent: None,
            download: None,
            field: None,
            filter_protocol: String::new(),
            source_ip: String::new(),
            destination_ip: String::new(),
            source_mac: String::new(),
            destination_mac: String::new(),
            row_start: String::new(),
            row_end: String::new(),
            relative_start: String::new(),
            relative_end: String::new(),
            follow_rows: false,
        }
    }
}

impl Remote {
    pub fn from_store(store: config::RemoteConfigStore) -> Self {
        let store = store.normalized();
        let cfg = store.active_config().clone();
        let initial = transport::initial_profile();
        let (host, profile) = if initial.is_preview() {
            ("remote-host".to_owned(), Profile::PreviewV4)
        } else {
            (cfg.host.clone(), Profile::custom_profile(store.active_remote_profile()))
        };
        Self {
            host,
            profile,
            store,
            live_tail_frames: cfg.live_tail_frames,
            config: cfg,
            ..Self::default()
        }
    }

    pub fn from_config(config: config::RemoteConfig) -> Self {
        Self::from_store(config::RemoteConfigStore::from_single(config))
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn from_default_config() -> Self {
        let (store, warning) = config::RemoteConfigStore::load_default();
        let mut remote = Self::from_store(store);
        if let Some(error) = warning {
            remote.notice = Some(format!("远端配置读取失败，已使用默认配置：{error}"));
        }
        remote
    }

    pub fn load_initial() -> Self {
        #[cfg(not(test))]
        {
            Self::from_default_config()
        }
        #[cfg(test)]
        {
            Self::from_config(config::RemoteConfig {
                host: "remote-host".into(),
                ..Default::default()
            })
        }
    }

    #[cfg(test)]
    pub fn config(&self) -> &config::RemoteConfig {
        &self.config
    }

    pub fn live_tail_frames(&self) -> u64 {
        self.live_tail_frames
    }

    pub fn config_store(&self) -> &config::RemoteConfigStore {
        &self.store
    }

    pub fn profiles(&self) -> &[config::RemoteHostProfile] {
        &self.store.profiles
    }

    pub fn active_profile_id(&self) -> &str {
        &self.store.active_id
    }

    pub fn active_profile_tag(&self) -> &str {
        &self.store.active().tag
    }

    #[allow(dead_code)]
    pub fn take_close_cancelled(&mut self) -> bool {
        std::mem::take(&mut self.close_cancelled)
    }

    fn switch_profile_now(&mut self, id: &str, ctx: &egui::Context) {
        if self.store.active_id == id || self.store.profile(id).is_none() {
            return;
        }
        let old_cfg = self.config.clone();
        if !self.store.select_profile(id) {
            return;
        }
        let persist = !cfg!(test) || std::env::var_os("PROTOCOL_ANALYZER_REMOTE_CONFIG").is_some();
        let save_notice = if persist {
            self.store.save_default().err()
        } else {
            None
        };
        let new_cfg = self.store.active_config().clone();
        let host_changed = connection_settings_changed(&old_cfg, &new_cfg)
            || (!self.profile.is_preview() && matches!(self.profile, Profile::Official));
        if host_changed || matches!(self.link, Link::Available | Link::Connecting) {
            self.disconnect();
        }
        let open = self.open;
        let entered = self.entered;
        let on_demand_mode = self.on_demand_mode;
        let store = self.store.clone();
        let request_seq = self.request_seq.wrapping_add(1);
        let profile = if self.profile.is_preview() {
            self.profile
        } else {
            Profile::custom_profile(store.active_remote_profile())
        };
        #[cfg(test)]
        let fixture_bridge = self.fixture_bridge;
        #[cfg(test)]
        let range_fixture = self.range_fixture.clone();
        #[cfg(test)]
        let detail_fixture = self.detail_fixture.clone();
        *self = Self {
            open,
            entered,
            on_demand_mode,
            #[cfg(test)]
            fixture_bridge,
            #[cfg(test)]
            range_fixture,
            #[cfg(test)]
            detail_fixture,
            host: new_cfg.host.clone(),
            profile,
            store,
            live_tail_frames: new_cfg.live_tail_frames,
            config: new_cfg,
            request_seq,
            pending_seq: request_seq,
            notice: save_notice.clone(),
            ..Self::default()
        };
        if !self.host.trim().is_empty() {
            self.connect(ctx);
            if self.notice.is_none() {
                self.notice = save_notice;
            }
        }
    }

    pub fn apply_profile_store(
        &mut self,
        store: config::RemoteConfigStore,
        save: bool,
    ) -> Result<(), String> {
        let normalized = store.normalized();
        normalized.validate()?;
        let cfg = normalized.active_config().clone();
        let connection_changed = self.store.active_id != normalized.active_id
            || connection_settings_changed(&self.config, &cfg)
            || self.store.active_remote_profile().target_os
                != normalized.active_remote_profile().target_os
            || (!self.profile.is_preview() && matches!(self.profile, Profile::Official));
        // An edit must not save a different connection before the user
        // decides what to do with a recording on the previous server.
        if connection_changed && self.has_pending_download() {
            return Err("正在保存远端录制，完成后再更改连接。".into());
        }
        if connection_changed && self.background_recording_known().is_some() {
            return Err("这台主机可能还在录制。请先核对录制，或从工作台左上角切换主机。".into());
        }
        if save {
            normalized.save_default()?;
        }
        self.store = normalized;
        if connection_changed {
            self.invalidate_connection_for_reconfig();
        }
        self.live_tail_frames = cfg.live_tail_frames;
        self.config = cfg.clone();
        self.host = cfg.host.clone();
        if connection_changed && !self.profile.is_preview() {
            self.profile = Profile::custom_profile(self.store.active_remote_profile());
        }
        self.sync_active_target_os();
        Ok(())
    }

    #[cfg(test)]
    pub fn save_profile_store(&mut self, store: config::RemoteConfigStore) -> Result<(), String> {
        let persist = !cfg!(test) || std::env::var_os("PROTOCOL_ANALYZER_REMOTE_CONFIG").is_some();
        self.apply_profile_store(store, persist)
    }

    #[cfg(test)]
    pub fn apply_config(&mut self, config: config::RemoteConfig, save: bool) -> Result<(), String> {
        let cfg = config.normalized();
        cfg.validate()?;
        let mut next_store = self.store.clone();
        next_store.active_mut().config = cfg;
        self.apply_profile_store(next_store, save)
    }

    fn invalidate_connection_for_reconfig(&mut self) {
        let was_active = matches!(self.link, Link::Available | Link::Connecting)
            || self.pending.is_some()
            || !self.session.is_empty()
            || !self.recording.is_null();
        let open = self.open;
        let entered = self.entered;
        let on_demand_mode = self.on_demand_mode;
        let profile = self.profile;
        let store = self.store.clone();
        let config = self.config.clone();
        let host = self.host.clone();
        let request_seq = self.request_seq.wrapping_add(1);
        #[cfg(test)]
        let fixture_bridge = self.fixture_bridge;
        #[cfg(test)]
        let range_fixture = self.range_fixture.clone();
        #[cfg(test)]
        let detail_fixture = self.detail_fixture.clone();
        *self = Self {
            open,
            entered,
            on_demand_mode,
            #[cfg(test)]
            fixture_bridge,
            #[cfg(test)]
            range_fixture,
            #[cfg(test)]
            detail_fixture,
            host,
            profile,
            store,
            live_tail_frames: config.live_tail_frames,
            config,
            request_seq,
            pending_seq: request_seq,
            notice: was_active.then(|| "远端连接设置已更改，已断开旧会话，请重新连接".into()),
            ..Self::default()
        };
    }

    pub fn connect_now(&mut self, ctx: &egui::Context) {
        self.connect(ctx);
    }

    pub fn can_start_service(&self) -> bool {
        let host = self.host.trim();
        !host.is_empty()
            && valid_host(host)
            && (!self.profile.is_preview() || host == "remote-host")
            && self.profile.has_service_start()
    }

    pub fn start_service_now(&mut self, ctx: &egui::Context) {
        self.change_service(ServiceAction::Start, ctx);
    }

    pub fn can_restart_service(&self) -> bool {
        self.profile.service_restart(self.configured_host()).is_ok()
    }

    pub fn restart_service_now(&mut self, ctx: &egui::Context) {
        self.change_service(ServiceAction::Restart, ctx);
    }

    fn change_service(&mut self, action: ServiceAction, ctx: &egui::Context) {
        let op = match action {
            ServiceAction::Start => Op::ServiceStart,
            ServiceAction::Restart => Op::ServiceRestart,
        };
        let verb = action.verb();
        if self.pending.is_some() {
            if self.pending_is_background_status() {
                self.queued_user_op = Some(QueuedAction::ChangeService(action));
                ctx.request_repaint();
            }
            return;
        }
        let host = self.host.trim().to_owned();
        if host.is_empty() {
            self.error = Some((op, "请先在「远端采集」设置中配置 SSH 主机".into()));
            return;
        }
        let command = match action {
            ServiceAction::Start => self.profile.service_start(&host),
            ServiceAction::Restart => self.profile.service_restart(&host),
        };
        if let Err(error) = command {
            self.store_operation_error(op, &error);
            return;
        }
        if self.source != host && self.pending_start.is_some() {
            self.error = Some((
                op,
                format!("请先核对 {} 的开始请求，再切换主机", self.source),
            ));
            return;
        }
        if self.config.host != host {
            self.config.host = host.clone();
            if matches!(self.profile, Profile::Custom(_)) {
                self.profile = Profile::custom_profile(config::RemoteProfile {
                    config: self.config.clone(),
                    target_os: self.store.active_remote_profile().target_os,
                });
            }
        }
        if self.source != host {
            let open = self.open;
            let entered = self.entered;
            let on_demand_mode = self.on_demand_mode;
            let profile = self.profile;
            let store = self.store.clone();
            let config = self.config.clone();
            let request_seq = self.request_seq.wrapping_add(1);
            #[cfg(test)]
            let fixture_bridge = self.fixture_bridge;
            #[cfg(test)]
            let range_fixture = self.range_fixture.clone();
            #[cfg(test)]
            let detail_fixture = self.detail_fixture.clone();
            *self = Self {
                open,
                entered,
                on_demand_mode,
                #[cfg(test)]
                fixture_bridge,
                #[cfg(test)]
                range_fixture,
                #[cfg(test)]
                detail_fixture,
                host: host.clone(),
                source: host,
                profile,
                store,
                live_tail_frames: config.live_tail_frames,
                config,
                request_seq,
                pending_seq: request_seq,
                ..Self::default()
            };
        }
        self.client = None;
        self.detail_fetcher = None;
        self.recording_checked = None;
        self.idle_checked = None;
        self.discovery = false;
        self.verify.clear();
        self.follow_rows = false;
        self.one_click = false;
        self.one_click_booted = false;
        #[cfg(test)]
        if let Some(bridge) = self.fixture_bridge {
            let (tx, rx) = mpsc::sync_channel(1);
            tx.try_send(bridge(&self.source, json!({"v":1,"id":"1","op":op.wire()})))
                .unwrap();
            self.pending_seq = self.request_seq;
            self.pending = Some(Pending {
                op,
                args: Value::Null,
                rx,
            });
            self.link = Link::Connecting;
            self.error = None;
            self.notice = Some(format!("正在{verb}远端采集服务…"));
            ctx.request_repaint();
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let wake = ctx.clone();
        match self
            .client()
            .and_then(|client| client.submit_service(action, tx, move || wake.request_repaint()))
        {
            Ok(()) => {
                self.pending_seq = self.request_seq;
                self.pending = Some(Pending {
                    op,
                    args: Value::Null,
                    rx,
                });
                self.link = Link::Connecting;
                self.error = None;
                self.notice = Some(format!("正在{verb}远端采集服务…"));
            }
            Err(error) => {
                self.lose_link();
                self.store_operation_error(op, &error);
            }
        }
    }

    pub fn disconnect_now(&mut self) {
        self.disconnect();
    }

    pub fn is_connected(&self) -> bool {
        self.link == Link::Available
    }

    pub fn is_connecting(&self) -> bool {
        self.link == Link::Connecting
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn server_name(&self) -> &str {
        &self.server
    }

    pub fn configured_host(&self) -> &str {
        self.host.trim()
    }

    pub fn error_message(&self) -> Option<&str> {
        self.error.as_ref().map(|(_, message)| message.as_str())
    }

    fn store_operation_error(&mut self, op: Op, error: &Error) {
        let raw = error.to_string();
        let message = ssh_connection_error(&raw, self.config.port).unwrap_or(raw);
        self.error = Some((op, message));
    }

    fn start_permission_error(&self) -> bool {
        self.error.as_ref().is_some_and(|(op, message)| {
            *op == Op::Start && message.starts_with("远端：permission_denied:")
        })
    }

    fn windows_capture_permission_hint(&self) -> Option<&'static str> {
        if !self.start_permission_error() {
            return None;
        }
        self.profile.targets_windows().then_some(
            "请管理员检查 Windows 采集服务的运行权限，然后重试。",
        )
    }

    pub fn capture_permission_diagnostic(&self) -> Option<String> {
        if !self.start_permission_error() {
            return None;
        }
        let cfg = self.profile.config()?;
        if self.profile.targets_windows() {
            return None;
        }
        Some(format!(
            "Linux · AF_PACKET · 缺少网卡采集权限 (CAP_NET_RAW) · {}",
            cfg.agent_bin
        ))
    }

    pub fn notice_message(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    pub fn interface_summaries(&self) -> Vec<(String, String, bool)> {
        self.interfaces
            .iter()
            .filter_map(|item| {
                let name = item["name"].as_str()?.to_owned();
                let state = s(&item["state"]);
                let supported = item["supported"] == true;
                Some((name, state, supported))
            })
            .collect()
    }

    /// Concise action feedback for the shared workspace footer.
    #[cfg(test)]
    pub fn listen_feedback(&self) -> Option<&str> {
        self.listen_feedback_localized(crate::i18n::Language::ZhCn)
    }

    pub fn listen_feedback_localized(&self, lang: crate::i18n::Language) -> Option<&str> {
        if self.pending_start.is_some() {
            return Some(
                if self.pending.as_ref().is_some_and(|p| p.op == Op::Start) {
                    crate::i18n::t(lang, "Starting listener…", "正在开始监听…")
                } else {
                    crate::i18n::t(
                        lang,
                        "Start request unconfirmed; check status or retry in the source menu",
                        "开始请求结果待确认，请在来源菜单核对或重试同一请求",
                    )
                },
            );
        }
        if let Some((op, message)) = &self.error {
            if matches!(
                op,
                Op::ServiceStart | Op::ServiceRestart | Op::Start | Op::Stop
            ) {
                return Some(if message.contains("unit_missing") {
                    crate::i18n::t(
                        lang,
                        "Remote capture service is not installed; contact an administrator",
                        "正式监听服务尚未部署，请联系管理员",
                    )
                } else if message.contains("start_permission") {
                    crate::i18n::t(
                        lang,
                        "Current account lacks permission to start the remote service",
                        "管理员尚未授予当前账号启动服务的权限",
                    )
                } else if message.contains("permission_denied") {
                    self.windows_capture_permission_hint().unwrap_or_else(|| {
                        crate::i18n::t(
                            lang,
                            "Ask an admin to check remote capture permissions (CAP_NET_RAW)",
                            "请管理员检查远端网卡采集权限 (CAP_NET_RAW)",
                        )
                    })
                } else if message.contains("invalid_interface") {
                    crate::i18n::t(
                        lang,
                        "Selected interface is unavailable; choose another",
                        "所选网卡不可用，请重新选择",
                    )
                } else if matches!(op, Op::ServiceStart | Op::ServiceRestart) {
                    message.as_str()
                } else if *op == Op::Stop {
                    crate::i18n::t(
                        lang,
                        "Stop result unconfirmed; check remote status in the source menu",
                        "停止结果未确认，请在来源菜单核对远端状态",
                    )
                } else {
                    crate::i18n::t(
                        lang,
                        "Could not start listening; check details in the source menu",
                        "监听未能开始，请在来源菜单查看详情",
                    )
                });
            }
        }
        if let Some(pending) = &self.pending {
            if matches!(pending.op, Op::ServiceStart | Op::ServiceRestart) {
                return Some(self.source_status_localized(lang));
            }
            if matches!(pending.op, Op::Start | Op::Stop) {
                return Some(crate::i18n::t(lang, "Preparing…", "正在准备…"));
            }
        }
        if self.one_click {
            return Some(crate::i18n::t(lang, "Preparing…", "正在准备…"));
        }
        None
    }

    /// Compact connection and discovery status for the common workspace footer.
    /// Detailed errors remain available in the remote source controls.
    pub fn source_status(&self) -> &'static str {
        self.source_status_localized(crate::i18n::Language::ZhCn)
    }

    pub fn source_status_localized(&self, lang: crate::i18n::Language) -> &'static str {
        match self.link {
            Link::Connecting => match self.pending.as_ref().map(|p| p.op) {
                Some(Op::ServiceStart) => {
                    crate::i18n::t(lang, "Starting remote service", "正在启动远端服务")
                }
                Some(Op::ServiceRestart) => {
                    crate::i18n::t(lang, "Restarting remote service", "正在重启远端服务")
                }
                _ => crate::i18n::t(lang, "Connecting to remote", "正在连接远端"),
            },
            Link::Disconnected => crate::i18n::t(lang, "Remote Disconnected", "远端未连接"),
            Link::Lost => {
                if self
                    .error
                    .as_ref()
                    .is_some_and(|(_, message)| *message == Error::ServiceUnavailable.to_string())
                {
                    match self.profile {
                        Profile::Official | Profile::Custom(_) => crate::i18n::t(
                            lang,
                            "Remote service unavailable or not started",
                            "远端服务不可用或尚未启动",
                        ),
                        Profile::PreviewV4 => crate::i18n::t(
                            lang,
                            "Remote preview service unavailable or not started",
                            "远端预览服务不可用或尚未启动",
                        ),
                    }
                } else {
                    crate::i18n::t(
                        lang,
                        "Remote connection lost; check host settings",
                        "远端连接失效，请检查来源设置",
                    )
                }
            }
            Link::Available
                if self.discovery
                    || self
                        .pending
                        .as_ref()
                        .is_some_and(|p| matches!(p.op, Op::Interfaces | Op::Sessions { .. })) =>
            {
                crate::i18n::t(
                    lang,
                    "Connected, loading remote sessions",
                    "已连接，正在读取远端会话",
                )
            }
            Link::Available
                if self
                    .error
                    .as_ref()
                    .is_some_and(|(op, _)| matches!(op, Op::Interfaces | Op::Sessions { .. })) =>
            {
                crate::i18n::t(
                    lang,
                    "Failed to load remote sessions; check host settings",
                    "远端会话读取失败，请查看来源设置",
                )
            }
            Link::Available if self.missing_net_raw && !is_active(&self.recording) => {
                crate::i18n::t(
                    lang,
                    "Connected (recordings readable; new capture needs permission)",
                    "已连接，可查看录制。新建监听需要网卡采集权限",
                )
            }
            Link::Available if self.sessions.is_empty() && self.session.is_empty() => {
                crate::i18n::t(lang, "Connected · No remote sessions", "已连接，暂无远端会话")
            }
            Link::Available => crate::i18n::t(lang, "Remote Connected", "远端已连接"),
        }
    }

    /// The selected identity persists across a temporary disconnect so the
    /// analyzer can keep the already committed view without misattribution.
    pub fn selected_source(&self) -> Option<(feed::SourceId, u64, bool)> {
        if self.session.is_empty()
            || self.status["session_id"].as_str() != Some(self.session.as_str())
        {
            return None;
        }
        let count = unsigned(&self.status["packets"])?;
        let interface = self.status["interface"].as_str()?.to_owned();
        let profile = match self.profile {
            Profile::Official => "正式",
            Profile::Custom(_) => "远端",
            Profile::PreviewV4 => "v4 预览",
        };
        Some((
            feed::SourceId {
                host: self.source.clone(),
                profile,
                profile_id: format!(
                    "{}:{}:{}",
                    self.active_profile_id(),
                    self.config.port.unwrap_or(22),
                    self.config.state_dir
                ),
                generation: self.status["generation"].as_str().map(str::to_owned),
                started_ns: unsigned(&self.status["started_ns"]),
                session: self.session.clone(),
                interface,
            },
            count,
            self.link == Link::Available,
        ))
    }
    /// Last observed bounds for the identified session, inclusive. A stale
    /// disconnected status is not a fresh server confirmation.
    pub fn selected_time_bounds(&self) -> Option<(u64, u64)> {
        let (_, count, _) = self.selected_source()?;
        if count == 0 {
            return None;
        }
        let first = unsigned(&self.status["first_ns"])?;
        let last = unsigned(&self.status["last_ns"])?;
        (last >= first).then_some((first, last))
    }

    /// An optional statement about this exact prefix. Older agents and
    /// recovered sessions omit it. Never infer ordering from a high water mark.
    pub fn selected_ordered_after(&self) -> Option<u64> {
        let (_, count, live_status) = self.selected_source()?;
        let after = unsigned(&self.status["ordered_after"])?;
        (live_status && count != 0 && after <= count).then_some(after)
    }

    /// The last observed selected-session state. A disconnected connection
    /// makes its freshness uncertain, as reported separately by selected_source.
    pub fn selected_source_state(&self) -> Option<&str> {
        self.selected_source()?;
        self.status["state"].as_str()
    }

    /// Exclusive resume cursor for the initial feed of the selected session.
    pub fn initial_feed_offset(&self, committed_count: u64) -> u64 {
        let tail = self.live_tail_frames();
        if tail == 0 || self.selected_source_state() != Some("running") {
            return 0;
        }
        committed_count.saturating_sub(tail)
    }

    pub fn selected_source_finished(&self) -> Option<bool> {
        match self.selected_source_state()? {
            "running" | "stopping" => Some(false),
            "stopped" | "failed" | "interrupted" => Some(true),
            _ => None,
        }
    }

    /// Statistics belong only to the selected, identified terminal session.
    pub(crate) fn selected_terminal_capture_stats(&self) -> Option<RemoteCaptureStats> {
        if !self.selected_source_finished()? {
            return None;
        }
        self.selected_capture_stats()
    }

    /// A missing counter, including on an older server, is not a zero.
    pub(crate) fn selected_capture_stats(&self) -> Option<RemoteCaptureStats> {
        let (source, _, available) = self.selected_source()?;
        if !available
            || source.host.is_empty()
            || source.interface.is_empty()
            || self.selected_source_finished().is_none()
        {
            return None;
        }
        Some(RemoteCaptureStats {
            kernel_dropped: unsigned(&self.status["kernel_dropped"]),
            queue_dropped: unsigned(&self.status["queue_dropped"]),
            peak_queued_frames: unsigned(&self.status["peak_queued_frames"]),
            truncated: unsigned(&self.status["truncated"]),
            observed_uncommitted: unsigned(&self.status["observed_uncommitted"]),
            stop_reason: string(&self.status["stop_reason"]),
        })
    }

    /// Capability is advertised by the currently connected agent; absence is
    /// an explicit signal to keep the legacy full-frame source.
    pub fn supports_range_view(&self) -> bool {
        self.link == Link::Available && self.range_view_version == 1
    }

    pub fn supports_indexed_view(&self) -> bool {
        self.supports_range_view()
            && self.workbench_query
            && self.session_generation_capable
            && self
                .selected_source()
                .is_some_and(|(s, _, _)| s.generation.is_some())
    }
    #[cfg(test)]
    pub fn supports_comparison(&self) -> bool {
        self.supports_indexed_view() && self.workbench_compare
    }
    pub fn start_range_view(&self) -> Result<range_view::RangeView, String> {
        let (source, _, connected) = self.selected_source().ok_or("未选择有效远端会话")?;
        if !connected {
            return Err("远端连接未建立".into());
        }
        if !self.supports_range_view() {
            return Err("远端不支持按视窗查询；请使用兼容读取".into());
        }
        #[cfg(test)]
        if let Some(rpc) = &self.range_fixture {
            return range_view::RangeView::mock_with_capabilities(
                source,
                std::sync::Arc::clone(rpc),
                self.range_bucket_protocols,
                self.packet_snapshot,
            );
        }
        let recording_generation = if self.session_generation_capable {
            match self.status.get("generation") {
                None | Some(Value::Null) => None,
                Some(Value::String(value))
                    if value.len() == 32
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
                {
                    Some(value.clone())
                }
                Some(_) => return Err("远端录制身份无效".into()),
            }
        } else {
            None
        };
        if self.supports_indexed_view() {
            return range_view::RangeView::indexed(
                source,
                self.profile,
                recording_generation.ok_or("远端录制身份缺失")?,
                range_view::IndexFeatures {
                    review: self.workbench_review,
                    compare: self.workbench_compare,
                    binding: self.workbench_binding,
                    vlan: self.workbench_vlan,
                    lanes: self.workbench_lanes,
                    export: self.workbench_export,
                },
            );
        }
        range_view::RangeView::new(
            source,
            self.profile,
            self.range_bucket_protocols,
            self.packet_snapshot || recording_generation.is_some(),
            recording_generation,
        )
    }

    /// Synthetic selected source for Analyzer tests; no SSH is ever launched.
    #[cfg(test)]
    pub(crate) fn test_range_source(
        status: Value,
        rpc: Option<std::sync::Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
    ) -> Result<Self, String> {
        fn refuse_network(_: &str, _: Value) -> Reply {
            Err(Error::Transport("test fixture has no legacy agent".into()))
        }
        let session = status["session_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("test session_id missing")?
            .to_owned();
        let rpc = rpc.unwrap_or_else(|| {
            std::sync::Arc::new(|_| Err("test range response unavailable".into()))
        });
        let range_bucket_protocols = unsigned(&status["range_bucket_protocols"]) == Some(1);
        let remote = Self {
            range_bucket_protocols,
            source: "remote-host".into(),
            host: "remote-host".into(),
            session,
            status,
            link: Link::Available,
            entered: true,
            open: true,
            range_view_version: 1,
            fixture_bridge: Some(refuse_network),
            range_fixture: Some(rpc),
            ..Self::default()
        };
        remote
            .selected_source()
            .ok_or("test source status invalid")?;
        Ok(remote)
    }

    pub(crate) fn on_demand_head_active(&self) -> bool {
        self.on_demand_mode && self.frames_head
    }

    pub(crate) fn feed_max_bytes(&self) -> Option<usize> {
        self.on_demand_head_active()
            .then_some(ON_DEMAND_HEADER_BYTES)
    }

    pub(crate) fn request_full_packet(
        &mut self,
        source: &feed::SourceId,
        packet_id: u64,
        ctx: &egui::Context,
    ) {
        if packet_id == 0 || self.link != Link::Available || self.source.is_empty() {
            return;
        }
        let needs_restart = self
            .detail_fetcher
            .as_ref()
            .is_none_or(|fetcher| fetcher.host != self.source || fetcher.profile != self.profile);
        if needs_restart {
            self.detail_fetcher = None;
            #[cfg(test)]
            let fixture = self.detail_fixture.clone();
            match DetailFetcher::start(
                self.source.clone(),
                self.profile,
                #[cfg(test)]
                fixture,
            ) {
                Ok(fetcher) => self.detail_fetcher = Some(fetcher),
                Err(_) => return,
            }
        }
        if let Some(fetcher) = &self.detail_fetcher {
            fetcher.request(source.clone(), packet_id, ctx.clone());
        }
    }

    pub(crate) fn poll_full_packet(
        &mut self,
    ) -> Option<(feed::SourceId, u64, Result<Vec<u8>, String>)> {
        self.detail_fetcher.as_ref()?.results.try_recv().ok()
    }

    /// `resume_after` must equal the number of frames already committed to
    /// this exact identity; zero creates a fresh view.
    pub fn start_feed(
        &self,
        ctx: &egui::Context,
        resume_after: u64,
    ) -> Result<feed::RemoteFeed, String> {
        let (id, count, connected) = self.selected_source().ok_or("未选择有效远端会话")?;
        if !connected {
            return Err("远端连接未建立".into());
        }
        if resume_after > count && self.selected_source_finished() != Some(false) {
            return Err("本地帧数超过远端已提交范围".into());
        }
        let max_bytes = self.feed_max_bytes();
        feed::RemoteFeed::start(
            id,
            self.profile,
            count.max(resume_after),
            resume_after,
            self.max_frames,
            self.frames_b64,
            max_bytes,
            ctx.clone(),
        )
    }
    fn ready(&self) -> bool {
        self.link == Link::Available && self.pending.is_none()
    }

    fn pending_is_background_status(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| p.op == Op::Status) && !self.discovery
    }

    pub(super) fn interactive_ready(&self) -> bool {
        self.link == Link::Available
            && self.queued_user_op.is_none()
            && (self.pending.is_none() || self.pending_is_background_status())
    }

    pub(super) fn user_busy(&self) -> bool {
        (self.pending.is_some() && !self.pending_is_background_status())
            || self.queued_user_op.is_some()
    }

    pub(super) fn refresh_sessions(&mut self, ctx: &egui::Context) {
        if self.pending_is_background_status() {
            self.queued_user_op = Some(QueuedAction::RefreshSessions);
            ctx.request_repaint();
            return;
        }
        self.discover(ctx);
    }

    fn request_or_queue(&mut self, op: Op, args: Value, ctx: &egui::Context) {
        if self.pending_is_background_status() {
            self.queued_user_op = Some(QueuedAction::Request(op, args));
            ctx.request_repaint();
            return;
        }
        self.request(op, args, ctx);
    }

    fn dispatch_queued_user_op(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() || self.link != Link::Available {
            return;
        }
        let Some(action) = self.queued_user_op.take() else {
            return;
        };
        match action {
            QueuedAction::Request(op, args) => {
                self.request(op, args, ctx);
            }
            QueuedAction::Stop(key) => self.stop_if_current(&key, ctx),
            QueuedAction::RefreshSessions => {
                self.discover(ctx);
            }
            QueuedAction::BeginListening => {
                self.begin_listening(ctx);
            }
            QueuedAction::ChangeService(action) => {
                self.change_service(action, ctx);
            }
            QueuedAction::QueryRows(nav) => {
                self.query_rows(nav, ctx);
            }
        }
    }

    pub(crate) fn poll_background(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
    }

    fn request(&mut self, op: Op, args: Value, ctx: &egui::Context) -> bool {
        if self.pending.is_some() || (op != Op::Hello && self.link != Link::Available) {
            return false;
        }
        if self
            .error
            .as_ref()
            .is_some_and(|(failed, _)| failed.wire() == op.wire())
        {
            self.error = None;
        }
        let mut request = args.clone();
        request["v"] = json!(1);
        request["id"] = json!("1");
        request["op"] = json!(op.wire());
        match self.submit(request, ctx) {
            Ok(rx) => {
                self.pending_seq = self.request_seq;
                self.pending = Some(Pending { op, args, rx });
                true
            }
            Err(error) => {
                if matches!(error, Error::Transport(_)) {
                    self.lose_link();
                }
                self.store_operation_error(op, &error);
                false
            }
        }
    }

    fn submit(
        &mut self,
        request: Value,
        ctx: &egui::Context,
    ) -> Result<mpsc::Receiver<Reply>, Error> {
        let (tx, rx) = mpsc::sync_channel(1);
        #[cfg(test)]
        if let Some(bridge) = self.fixture_bridge {
            tx.try_send(bridge(&self.source, request)).unwrap();
            ctx.request_repaint();
            return Ok(rx);
        }
        let wake = ctx.clone();
        self.client()?
            .submit(request, tx, move || wake.request_repaint())?;
        Ok(rx)
    }

    fn client(&mut self) -> Result<&Client, Error> {
        if self.client.is_none() {
            self.client = Some(Client::new(self.source.clone(), self.profile)?);
        }
        Ok(self.client.as_ref().unwrap())
    }

    fn request_segments(&mut self, after: u32, ctx: &egui::Context) {
        let mut args = json!({"session_id": self.session, "limit": 32, "after_segment": after});
        if let Some(generation) = self.status["generation"].as_str() {
            args["generation"] = json!(generation);
        }
        self.request_or_queue(Op::Segments, args, ctx);
    }

    pub(crate) fn has_pending_download(&self) -> bool {
        self.download.is_some()
    }
    pub(crate) fn can_save_recording(&self) -> bool {
        self.interactive_ready()
            && self.save_intent.is_none()
            && self.save_dialog.is_none()
            && self.full_save_target().is_some()
    }
    pub(crate) fn save_recording(&mut self) {
        if self.can_save_recording() {
            self.save_intent = self.full_save_target()
        }
    }

    fn full_save_target(&self) -> Option<SaveTarget> {
        let (_, packets, current) = self.selected_source()?;
        (current
            && self.selected_source_state() == Some("stopped")
            && packets > 0
            && self.status["generation"]
                .as_str()
                .is_some_and(|g| !g.is_empty()))
        .then_some(SaveTarget::Recording { packets })
    }

    fn start_download(
        &mut self,
        segment: impl Into<SaveTarget>,
        destination: std::path::PathBuf,
        ctx: &egui::Context,
    ) {
        if !self.ready() || self.session.is_empty() {
            return;
        }
        let destination = if destination.extension().is_none() {
            destination.with_extension("pcap")
        } else if destination
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pcap"))
        {
            destination
        } else {
            self.error = Some((Op::Download, "请选择 .pcap 文件名".into()));
            return;
        };
        let task = Download::new(
            self.session.clone(),
            string(&self.status["generation"]),
            segment,
            destination,
        )
        .with_b64(self.export_b64);
        let progress = task.progress.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let wake = ctx.clone();
        let result = self
            .client()
            .and_then(|client| client.submit_download(task, tx, move || wake.request_repaint()));
        match result {
            Ok(()) => {
                self.pending_seq = self.request_seq;
                self.pending = Some(Pending {
                    op: Op::Download,
                    args: Value::Null,
                    rx,
                });
                self.download = Some(progress);
                self.error = None;
                self.notice = None;
            }
            Err(error) => {
                if matches!(error, Error::Transport(_)) {
                    self.lose_link();
                }
                self.error = Some((Op::Download, error.to_string()));
            }
        }
    }

    fn lose_link(&mut self) {
        self.missing_net_raw = false;
        self.link = Link::Lost;
        self.client = None;
        self.detail_fetcher = None;
        self.queued_user_op = None;
        self.save_dialog = None;
        self.save_intent = None;
        self.discovery = false;
        self.verify.clear();
        self.follow_rows = false;
    }

    fn connect(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let host = self.host.trim().to_owned();
        if host.is_empty() {
            self.error = Some((Op::Hello, "请先在「远端采集」设置中配置 SSH 主机".into()));
            return;
        }
        if !valid_host(&host) {
            self.error = Some((Op::Hello, "SSH 主机格式无效".into()));
            return;
        }
        if self.profile == Profile::PreviewV4 && host != "remote-host" {
            self.error = Some((Op::Hello, "远端 v4 预览仅支持 remote-host 主机别名".into()));
            self.one_click = false;
            return;
        }
        if self.source != host && self.pending_start.is_some() {
            self.error = Some((
                Op::Hello,
                format!("请先核对 {} 的开始请求，再切换主机", self.source),
            ));
            return;
        }
        if self.config.host != host {
            self.config.host = host.clone();
            if matches!(self.profile, Profile::Custom(_)) {
                self.profile = Profile::custom_profile(config::RemoteProfile {
                    config: self.config.clone(),
                    target_os: self.store.active_remote_profile().target_os,
                });
            }
        }
        if self.source != host {
            let open = self.open;
            let entered = self.entered;
            let on_demand_mode = self.on_demand_mode;
            let profile = self.profile;
            let store = self.store.clone();
            let config = self.config.clone();
            let request_seq = self.request_seq.wrapping_add(1);
            let one_click = self.one_click;
            let one_click_booted = self.one_click_booted;
            #[cfg(test)]
            let fixture_bridge = self.fixture_bridge;
            #[cfg(test)]
            let range_fixture = self.range_fixture.clone();
            #[cfg(test)]
            let detail_fixture = self.detail_fixture.clone();
            *self = Self {
                open,
                entered,
                on_demand_mode,
                #[cfg(test)]
                fixture_bridge,
                #[cfg(test)]
                range_fixture,
                #[cfg(test)]
                detail_fixture,
                host: host.clone(),
                source: host,
                profile,
                store,
                live_tail_frames: config.live_tail_frames,
                config,
                request_seq,
                pending_seq: request_seq,
                one_click,
                one_click_booted,
                ..Self::default()
            };
        }
        self.client = None;
        self.sync_active_target_os();
        self.link = Link::Connecting;
        self.detail_fetcher = None;
        self.recording_checked = None;
        self.idle_checked = None;
        self.error = None;
        self.notice = None;
        if !self.request(Op::Hello, json!({}), ctx) {
            self.lose_link();
        }
    }

    fn disconnect(&mut self) {
        if matches!(self.link, Link::Available | Link::Connecting) || self.pending.is_some() {
            let pending_op = self.pending.take().map(|p| p.op);
            self.queued_user_op = None;
            self.request_seq = self.request_seq.wrapping_add(1);
            self.link = Link::Disconnected;
            self.client = None;
            self.detail_fetcher = None;
            self.download = None;
            self.save_dialog = None;
            self.save_intent = None;
            self.discovery = false;
            self.verify.clear();
            self.follow_rows = false;
            self.error = None;
            self.notice = match pending_op {
                Some(Op::ServiceStart) => Some("启动结果未确认；请重新连接检查服务状态".into()),
                Some(Op::ServiceRestart) => Some("重启结果未确认；请重新连接检查服务状态".into()),
                Some(Op::Start) => Some("录制请求结果待确认；请重新连接核对原会话".into()),
                _ => None,
            };
            self.one_click = false;
        }
    }

    fn start_isolated_service(&mut self, ctx: &egui::Context) {
        if !self.one_click
            || self.one_click_booted
            || !(self.profile == Profile::PreviewV4 && self.source == "remote-host"
                || self.profile.is_standard()
                    && valid_host(&self.source)
                    && self.profile.has_service_start())
            || self.host.trim() != self.source
            || self.pending.is_some()
        {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let wake = ctx.clone();
        #[cfg(test)]
        if let Some(bridge) = self.fixture_bridge {
            tx.try_send(bridge(
                &self.source,
                json!({"v":1,"id":"1","op":"service_start"}),
            ))
            .unwrap();
            self.pending_seq = self.request_seq;
            self.pending = Some(Pending {
                op: Op::ServiceStart,
                args: Value::Null,
                rx,
            });
            self.link = Link::Connecting;
            self.one_click_booted = true;
            return;
        }
        match self.client().and_then(|client| {
            client.submit_service(ServiceAction::Start, tx, move || wake.request_repaint())
        }) {
            Ok(()) => {
                self.pending_seq = self.request_seq;
                self.pending = Some(Pending {
                    op: Op::ServiceStart,
                    args: Value::Null,
                    rx,
                });
                self.link = Link::Connecting;
                self.error = None;
                self.notice = Some("正在准备远端服务…".into());
                self.one_click_booted = true;
            }
            Err(error) => {
                self.one_click = false;
                self.error = Some((Op::ServiceStart, error.to_string()));
            }
        }
    }

    fn read_host_interfaces(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() || !self.profile.is_standard() || !valid_host(&self.source) {
            return;
        }
        #[cfg(test)]
        if let Some(bridge) = self.fixture_bridge {
            let (tx, rx) = mpsc::sync_channel(1);
            tx.try_send(bridge(
                &self.source,
                json!({"v":1,"id":"1","op":"host_interfaces"}),
            ))
            .unwrap();
            self.pending_seq = self.request_seq;
            self.pending = Some(Pending {
                op: Op::HostInterfaces,
                args: Value::Null,
                rx,
            });
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let wake = ctx.clone();
        match self
            .client()
            .and_then(|c| c.submit_host_interfaces(tx, move || wake.request_repaint()))
        {
            Ok(()) => {
                self.pending_seq = self.request_seq;
                self.pending = Some(Pending {
                    op: Op::HostInterfaces,
                    args: Value::Null,
                    rx,
                })
            }
            Err(e) => {
                if !self.is_service_unavailable_error() {
                    self.error = Some((Op::HostInterfaces, e.to_string()));
                }
            }
        }
    }

    fn begin_listening(&mut self, ctx: &egui::Context) {
        if self.pending_start.is_some() || self.one_click {
            return;
        }
        if self.pending.is_some() {
            if self.pending_is_background_status() {
                self.queued_user_op = Some(QueuedAction::BeginListening);
                ctx.request_repaint();
            }
            return;
        }
        if !self.profile.is_standard() {
            self.error = Some((Op::Start, "当前预览模式不支持自定义网卡监听".into()));
            return;
        }
        if !valid_host(&self.source) || self.host.trim() != self.source {
            self.error = Some((
                Op::Start,
                "目标主机已变更或尚未连接，请先连接当前主机后再开始监听".into(),
            ));
            return;
        }
        if !self
            .interfaces
            .iter()
            .any(|x| x["supported"] == true && x["name"].as_str() == Some(self.interface.as_str()))
        {
            return;
        }
        if self.link != Link::Available && !self.profile.has_service_start() {
            self.error = Some((
                Op::ServiceStart,
                "远端采集服务未连接且未配置自动启动命令，请先在远端启动服务并重新连接".into(),
            ));
            return;
        }
        if self
            .error
            .as_ref()
            .is_some_and(|(op, _)| matches!(op, Op::Start | Op::ServiceStart))
        {
            self.error = None;
        }
        self.one_click = true;
        self.one_click_booted = false;
        self.one_click_pages = 0;
        if self.link == Link::Available {
            self.discover(ctx);
        } else {
            self.start_isolated_service(ctx);
        }
    }

    #[cfg(test)]
    fn start_preview_recording(&mut self, ctx: &egui::Context) {
        if self.host.trim() != "remote-host" || self.pending.is_some() {
            self.error = Some((Op::Hello, "一键远端录制仅支持空闲的 remote-host 工作区".into()));
            return;
        }
        if self.profile == Profile::Official
            && (matches!(self.link, Link::Available | Link::Connecting)
                || self.last_rx.is_some()
                || !self.session.is_empty()
                || !self.recording.is_null()
                || self.pending_start.is_some())
        {
            self.error = Some((
                Op::Hello,
                "当前正式工作区已有连接或会话；请保留并先处理现有会话".into(),
            ));
            return;
        }
        self.profile = Profile::PreviewV4;
        self.source = "remote-host".into();
        self.host = "remote-host".into();
        self.one_click = true;
        self.one_click_booted = false;
        self.one_click_pages = 0;
        self.connect(ctx);
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.pending.as_ref() else {
            return;
        };
        match pending.rx.try_recv() {
            Ok(result) => {
                let request = self.pending.take().unwrap();
                if self.pending_seq != self.request_seq {
                    return;
                }
                // SSH requests already sent can complete independently of viewing.
                // Keep the old view and reconcile mutations on the next connection.
                if request.op == Op::Download
                    || request.op == Op::HostInterfaces
                    || self.link == Link::Available
                    || (self.link == Link::Connecting
                        && matches!(
                            request.op,
                            Op::Hello | Op::ServiceStart | Op::ServiceRestart
                        ))
                {
                    self.receive(request, result, ctx);
                }
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                let request = self.pending.take().unwrap();
                let op = request.op;
                if op == Op::Download {
                    self.download = None;
                }
                self.one_click = false;
                self.client = None;
                self.lose_link();
                let error = Error::Transport("远端连接线程已意外退出，请重新连接".into());
                self.store_operation_error(op, &error);
            }
        }
    }

    fn receive(&mut self, request: Pending, result: Reply, ctx: &egui::Context) {
        let op = request.op;
        if op == Op::HostInterfaces {
            let keep_service_unavailable = self.is_service_unavailable_error();
            match result {
                Ok(v) if v["interfaces"].is_array() => {
                    self.missing_net_raw = false;
                    self.interfaces = array(&v["interfaces"]);
                    self.interface.clear();
                    self.notice = Some("远端服务尚未就绪；请选择接口后开始监听".into());
                }
                Ok(_) => {
                    if !keep_service_unavailable {
                        self.error = Some((op, "远端接口列表不完整".into()));
                    }
                }
                Err(e) => {
                    if !keep_service_unavailable {
                        self.error = Some((op, e.to_string()));
                    }
                }
            }
            return;
        }
        if matches!(op, Op::ServiceStart | Op::ServiceRestart) {
            self.client = None;
            self.detail_fetcher = None;
            self.link = Link::Disconnected;
            match result {
                Ok(_) => self.connect(ctx),
                Err(error) => {
                    self.one_click = false;
                    self.store_operation_error(op, &error);
                    self.notice = Some("请重新连接检查远端服务状态".into());
                }
            }
            return;
        }
        if op == Op::Download {
            self.download = None;
            match result {
                Ok(value) => {
                    self.notice = Some(format!(
                        "已保存 {} · {} B",
                        s(&value["filename"]),
                        s(&value["bytes"])
                    ))
                }
                Err(Error::Cancelled) => self.notice = Some("已取消保存".into()),
                Err(error) => {
                    if matches!(error, Error::Transport(_)) && self.link == Link::Available {
                        self.lose_link();
                    }
                    self.store_operation_error(op, &error);
                }
            }
            return;
        }
        let target = request.args["session_id"].as_str().unwrap_or_default();
        // An unverified heartbeat must not dispatch a queued mutation on
        // the strength of a previous successful heartbeat.
        if op == Op::Status && result.is_err() && self.recording["session_id"] == target {
            self.recording_checked = None;
        }
        let v = match result {
            Ok(v) => {
                self.last_rx = Some(Instant::now());
                v
            }
            Err(Error::ServiceUnavailable) => {
                self.lose_link();
                self.error = Some((op, Error::ServiceUnavailable.to_string()));
                if op == Op::Hello
                    && self.one_click
                    && !self.one_click_booted
                    && self.profile == Profile::PreviewV4
                {
                    self.start_isolated_service(ctx);
                } else if op == Op::Hello && self.profile.is_standard() && !self.one_click {
                    self.read_host_interfaces(ctx);
                } else {
                    self.one_click = false;
                    if op == Op::Start && self.pending_start.is_some() {
                        self.connect(ctx);
                        self.notice = Some("录制请求结果待确认，正在核对原会话".into());
                    }
                }
                return;
            }
            Err(error @ (Error::Transport(_) | Error::Cancelled)) => {
                self.lose_link();
                self.one_click = false;
                self.store_operation_error(op, &error);
                if op == Op::Start
                    && self.pending_start.is_some()
                    && !matches!(error, Error::Cancelled)
                {
                    self.connect(ctx);
                    self.notice = Some("录制请求结果待确认，正在核对原会话".into());
                }
                return;
            }
            Err(error @ (Error::InvalidRequest(_) | Error::LocalIo(_))) => {
                self.one_click = false;
                self.store_operation_error(op, &error);
                if op == Op::Status {
                    self.dispatch_queued_user_op(ctx);
                }
                return;
            }
            Err(error @ Error::Remote { .. }) => {
                self.last_rx = Some(Instant::now());
                if op == Op::Start
                    && matches!(&error, Error::Remote { code, .. } if code == "permission_denied" || code == "invalid_interface")
                {
                    self.one_click = false;
                    self.pending_start = None;
                    self.store_operation_error(op, &error);
                    self.notice = None;
                    return;
                }
                if self.one_click && op == Op::Status {
                    self.one_click = false;
                    self.discovery = false;
                    self.store_operation_error(op, &error);
                    return;
                }
                if op == Op::Start {
                    self.one_click = false;
                }
                if self.one_click && !matches!(op, Op::Start | Op::Status) {
                    self.one_click = false;
                    self.discovery = false;
                    self.store_operation_error(op, &error);
                    return;
                }
                // A valid error response confirms the bridge. An absent session can
                // also resolve a previously selected ID after a service restart.
                if op == Op::Status
                    && matches!(&error, Error::Remote { code, .. } if code == "not_found")
                {
                    if self.session == target {
                        self.select_session("");
                        self.notice = Some("原会话在远端已不可用".into());
                    }
                    if self.recording["session_id"].as_str() == Some(target) {
                        self.recording = Value::Null;
                        self.recording_checked = None;
                    }
                    if self
                        .pending_start
                        .as_ref()
                        .is_some_and(|(_, id)| id == target)
                    {
                        self.notice = Some("远端未找到上次开始请求，可用同一会话编号重试".into());
                    }
                } else {
                    self.store_operation_error(op, &error);
                }
                match op {
                    Op::Hello => self.lose_link(),
                    Op::Interfaces => {
                        self.request(Op::Sessions { append: false }, json!({"limit":32}), ctx);
                    }
                    Op::Sessions { append: false } if self.discovery => {
                        self.continue_discovery(ctx)
                    }
                    Op::Status if self.discovery => self.continue_discovery(ctx),
                    Op::Status => self.dispatch_queued_user_op(ctx),
                    Op::Start => self.request_status(target, ctx),
                    Op::Rows(_) => self.follow_rows = false,
                    _ => {}
                }
                return;
            }
        };
        if op == Op::Hello
            && self.profile == Profile::PreviewV4
            && v["capture_interfaces"] != json!(["pa21a"])
        {
            self.lose_link();
            self.one_click = false;
            self.error = Some((op, "v4 预览未确认唯一隔离接口 pa21a，未开始录制".into()));
            return;
        }
        if matches!(op, Op::Start | Op::Status | Op::Stop)
            && (target.is_empty()
                || v["session_id"].as_str() != Some(target)
                || (op == Op::Stop && request.args.get("generation").is_some()
                    && v["generation"] != request.args["generation"])
                || (matches!(op, Op::Start | Op::Status)
                    && self.pending_start.as_ref().is_some_and(|(iface, id)| {
                        id == target && v["interface"].as_str() != Some(iface.as_str())
                    }))
                || (self.profile == Profile::PreviewV4 && v["interface"] != "pa21a"))
        {
            self.one_click = false;
            self.discovery = false;
            self.recording_checked = None;
            self.error = Some((op, "远端返回的会话或接口不匹配；录制结果待核对".into()));
            if matches!(op, Op::Start | Op::Stop) && !target.is_empty() {
                self.request_status(target, ctx);
            } else if op == Op::Status {
                self.dispatch_queued_user_op(ctx);
            }
            return;
        }
        match op {
            Op::ServiceStart | Op::ServiceRestart | Op::HostInterfaces => {
                unreachable!("handled before ordinary RPC replies")
            }
            Op::Hello => {
                self.link = Link::Available;
                self.server = string(&v["host"]).unwrap_or_default();
                self.range_view_version = unsigned(&v["range_view"]).unwrap_or(0);
                self.workbench_query = unsigned(&v["workbench_query"]) == Some(1);
                self.workbench_compare = unsigned(&v["workbench_compare"]) == Some(1);
                self.workbench_review = unsigned(&v["workbench_review"]) == Some(1);
                self.workbench_binding = unsigned(&v["workbench_binding"]) == Some(1);
                self.workbench_vlan = unsigned(&v["workbench_vlan"]) == Some(1);
                self.workbench_lanes = unsigned(&v["workbench_lanes"]) == Some(1);
                self.workbench_export =
                    self.workbench_binding && unsigned(&v["workbench_export"]) == Some(1);
                self.range_bucket_protocols = unsigned(&v["range_bucket_protocols"]) == Some(1);
                self.packet_snapshot = range_view::snapshot_capability(&v);
                self.session_generation_capable = unsigned(&v["session_generation"]) == Some(1);
                self.frames_b64 = v["frames_b64"].as_u64() == Some(1);
                self.export_b64 = v["export_b64_max"]
                    .as_u64()
                    .is_some_and(|max| max >= download::B64_CHUNK_BYTES);
                self.frames_head = v["frames_head"].as_u64() == Some(1);
                self.max_frames = unsigned(&v["max_frames"])
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(7)
                    .min(2048);
                self.discover(ctx);
            }
            Op::Interfaces => {
                if self.one_click && !v["interfaces"].is_array() {
                    self.one_click = false;
                    self.discovery = false;
                    self.error = Some((op, "远端接口列表不完整，未开始录制".into()));
                    return;
                }
                self.missing_net_raw = !self.profile.targets_windows()
                    && v["capture_permission"] == "missing_net_raw";
                self.interfaces = array(&v["interfaces"]);
                if self.profile == Profile::PreviewV4 {
                    self.interfaces.retain(|x| x["name"] == "pa21a");
                }
                if !self.interfaces.iter().any(|x| {
                    x["supported"] == true && x["name"].as_str() == Some(self.interface.as_str())
                }) {
                    self.interface.clear();
                }
                if !self.one_click && self.interface.is_empty() {
                    if let Some(best) = select_preferred_interface(&self.interfaces) {
                        self.interface = best;
                    }
                }
                self.request(Op::Sessions { append: false }, json!({"limit":32}), ctx);
            }
            Op::Sessions { append } => {
                if self.one_click {
                    let valid = v["sessions"].as_array().is_some_and(|items| {
                        items.iter().all(|item| {
                            item["session_id"].as_str().is_some_and(|id| !id.is_empty())
                                && matches!(
                                    item["state"].as_str(),
                                    Some(
                                        "running"
                                            | "stopping"
                                            | "stopped"
                                            | "failed"
                                            | "interrupted"
                                    )
                                )
                        })
                    }) && v.get("next_after_session_id").is_some_and(|cursor| {
                        cursor.is_null() || cursor.as_str().is_some_and(|s| !s.is_empty())
                    });
                    if !valid {
                        self.one_click = false;
                        self.discovery = false;
                        self.error = Some((op, "远端会话状态不完整，未开始录制".into()));
                        return;
                    }
                    self.one_click_pages += 1;
                }
                let incoming = array(&v["sessions"]);
                if !append {
                    self.sessions.clear();
                }
                for entry in &incoming {
                    let pending_id = self.pending_start.as_ref().map(|(_, id)| id.as_str());
                    if !(self.discovery
                        && entry["session_id"].as_str() == pending_id
                        && pending_id.is_some())
                    {
                        self.observe_session(entry, false);
                    }
                }
                for entry in incoming {
                    self.upsert_session(&entry);
                }
                self.sessions_next = string(&v["next_after_session_id"]);
                if self.sessions_next.is_none() && !is_active(&self.recording) {
                    self.idle_checked = Some(Instant::now());
                }
                if self.one_click && self.sessions_next.is_some() {
                    let cursor = self.sessions_next.clone().unwrap();
                    let previous = request.args["after_session_id"].as_str().unwrap_or("");
                    if self.one_click_pages >= 8 || cursor.as_str() <= previous {
                        self.one_click = false;
                        self.discovery = false;
                        self.error = Some((op, "远端会话列表未完整读取，未开始录制".into()));
                    } else {
                        self.request(
                            Op::Sessions { append: true },
                            json!({"limit":32,"after_session_id":cursor}),
                            ctx,
                        );
                    }
                } else if (self.one_click || !append) && self.discovery {
                    self.continue_discovery(ctx);
                } else if self.session.is_empty() {
                    self.attach_active_session();
                }
            }
            Op::Start | Op::Status | Op::Stop => {
                let resolves_start = matches!(op, Op::Start | Op::Status)
                    && self
                        .pending_start
                        .as_ref()
                        .is_some_and(|(_, id)| id == target);
                if resolves_start
                    && matches!(
                        self.notice.as_deref(),
                        Some(
                            "正在开始 v4 隔离录制"
                                | "正在开始监听…"
                                | "录制请求结果待确认，正在核对原会话"
                        )
                    )
                {
                    self.notice = None;
                }
                let following = self.open && self.follow_rows && self.packet.is_null() && self.session == target;
                self.observe_session(&v, op == Op::Start);
                self.upsert_session(&v);
                if op == Op::Start {
                    self.pending_start = None;
                    self.one_click = false;
                }
                if op == Op::Status && self.discovery {
                    self.continue_discovery(ctx);
                } else if op == Op::Status && self.queued_user_op.is_some() {
                    self.dispatch_queued_user_op(ctx);
                } else if matches!(op, Op::Stop | Op::Status)
                    && following
                    && self.page.snapshot.as_deref() != v["packets"].as_str()
                {
                    self.query_rows(RowNav::Latest, ctx);
                }
            }
            Op::Rows(nav) => {
                match nav {
                    RowNav::First | RowNav::Latest => {
                        #[cfg(test)]
                        self.page.previous.clear();
                    }
                    #[cfg(test)]
                    RowNav::Next => {
                        if self.page.previous.len() == 128 {
                            self.page.previous.remove(0);
                        }
                        self.page.previous.push(self.page.cursor.clone());
                    }
                    #[cfg(test)]
                    RowNav::Previous => {
                        self.page.previous.pop();
                    }
                }
                self.page.rows = array(&v["rows"]);
                self.page.next = string(&v["next_after_id"]);
                self.page.snapshot = string(&v["snapshot_last_id"]);
                self.page.cursor = string(&request.args["after_id"]);
                self.page.signature = self.row_signature();
                if matches!(nav, RowNav::First | RowNav::Latest) {
                    self.page.latest = nav == RowNav::Latest;
                }
                if !self.packet.is_null()
                    && !self
                        .page
                        .rows
                        .iter()
                        .any(|row| row["packet_id"] == self.packet["row"]["packet_id"])
                {
                    self.clear_packet();
                }
            }
            Op::Segments => {
                if target != self.session || request.args["generation"] != self.status["generation"]
                {
                    return;
                }
                match download::Archive::from_reply(&v) {
                    Ok(page) => {
                        if page.segments.is_empty() {
                            self.notice = Some("当前会话暂无已封存的原文件".into());
                        } else if page.segments.len() == 1
                            && page.next.is_none()
                            && request.args["after_segment"] == 0
                        {
                            self.save_intent = Some(page.segments[0].into());
                        }
                        self.archive = page;
                    }
                    Err(error) => self.error = Some((op, error.to_string())),
                }
            }
            Op::Download => unreachable!("download reply handled above"),
        }
    }

    fn discover(&mut self, ctx: &egui::Context) {
        if self.request(Op::Interfaces, json!({}), ctx) {
            self.discovery = true;
            self.idle_checked = None;
            self.verify.clear();
            // Keep pinned session IDs even when the refreshed first page doesn't contain them.
            for id in [
                self.pending_start.as_ref().map(|(_, id)| id.as_str()),
                self.recording["session_id"]
                    .as_str()
                    .filter(|_| is_active(&self.recording)),
                Some(self.session.as_str()).filter(|id| !id.is_empty()),
            ]
            .into_iter()
            .flatten()
            {
                if !self.verify.iter().any(|existing| existing == id) {
                    self.verify.push_back(id.to_owned());
                }
            }
        }
    }

    fn continue_discovery(&mut self, ctx: &egui::Context) {
        if let Some(id) = self.verify.pop_front() {
            self.request_status(&id, ctx);
            return;
        }
        self.discovery = false;
        if self.one_click {
            self.one_click = false;
            if self.pending_start.is_some() {
                self.notice = Some("上次录制请求仍待确认；不会重复开始".into());
                return;
            }
            if is_active(&self.recording) {
                if let Some(id) = string(&self.recording["session_id"]) {
                    self.select_session(&id);
                    self.notice = Some("已打开现有远端录制".into());
                    self.request_status(&id, ctx);
                }
                return;
            }
            // Do this after reconnecting to an existing recording. A read-only
            // Agent can still serve every saved session and its original bytes.
            if self.missing_net_raw {
                self.error = Some((Op::Start, Error::Remote {
                    code: "permission_denied".into(),
                    message: "远端采集服务缺少 CAP_NET_RAW，未创建录制".into(),
                }.to_string()));
                return;
            }
            let desired = if self.profile == Profile::PreviewV4 {
                "pa21a".to_owned()
            } else {
                self.interface.clone()
            };
            if !self
                .interfaces
                .iter()
                .any(|x| x["name"].as_str() == Some(desired.as_str()) && x["supported"] == true)
            {
                self.error = Some((Op::Interfaces, "所选接口不可用，未开始监听".into()));
                return;
            }
            let n = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let id = format!("gui-{}-{n}", std::process::id());
            if self.request(
                Op::Start,
                json!({"interface":desired, "session_id":id}),
                ctx,
            ) {
                self.pending_start = Some((desired, id));
                self.notice = Some("正在开始监听…".into());
            }
            return;
        }
        if self.session.is_empty() {
            self.attach_active_session();
        }
        if !self.supports_range_view()
            && self.page.snapshot.is_none()
            && number(&self.status["packets"]) > 0
        {
            self.query_rows(RowNav::First, ctx);
        }
    }

    /// A completed recording is never a live preview. It can be large and
    /// must be opened explicitly. Reconnecting leaves an existing choice alone.
    fn attach_active_session(&mut self) {
        if self.session.is_empty() && is_active(&self.recording) {
            if let Some(id) = string(&self.recording["session_id"]) {
                self.select_session(&id);
            }
        }
    }

    fn select_session(&mut self, id: &str) {
        if self.session == id {
            return;
        }
        self.archive = Default::default();
        self.save_intent = None;
        self.save_dialog = None;
        self.session = id.into();
        self.status = Value::Null;
        self.page = RowPage::default();
        self.clear_packet();
        self.row_start.clear();
        self.row_end.clear();
        self.relative_start.clear();
        self.relative_end.clear();
        self.follow_rows = false;
        if let Some(status) = self
            .sessions
            .iter()
            .chain(std::iter::once(&self.recording))
            .find(|item| item["session_id"].as_str() == Some(id))
            .cloned()
        {
            self.set_status(&status);
        }
    }

    fn set_status(&mut self, v: &Value) {
        if self.status["generation"] != v["generation"]
            || self.status["started_ns"] != v["started_ns"]
        {
            self.archive = Default::default();
            self.save_intent = None;
            self.save_dialog = None;
        }
        if self
            .page
            .snapshot
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .zip(unsigned(&v["packets"]))
            .is_some_and(|(snapshot, committed)| snapshot > committed)
        {
            self.page = RowPage::default();
            self.clear_packet();
            self.notice = Some("远端已提交帧数少于原快照，请重新查询".into());
        }
        self.status = v.clone();
    }

    fn observe_session(&mut self, v: &Value, select: bool) {
        let Some(id) = v["session_id"].as_str() else {
            return;
        };
        self.verify.retain(|probe| probe != id);
        let matched_start = self
            .pending_start
            .as_ref()
            .is_some_and(|(_, pending_id)| pending_id == id);
        if matched_start {
            self.pending_start = None;
        }
        if is_active(v) || self.recording["session_id"].as_str() == Some(id) {
            self.recording = v.clone();
            self.recording_checked = Some(Instant::now());
            self.last_poll = Instant::now();
            if is_active(v) {
                self.idle_checked = None;
            } else {
                self.idle_checked = Some(Instant::now());
            }
        }
        if select || matched_start {
            self.select_session(id);
        }
        if self.session == id {
            if !is_active(v) {
                self.follow_rows = false;
            }
            self.set_status(v);
        }
    }

    fn upsert_session(&mut self, v: &Value) {
        let Some(id) = v["session_id"].as_str() else {
            return;
        };
        if let Some(item) = self
            .sessions
            .iter_mut()
            .find(|item| item["session_id"].as_str() == Some(id))
        {
            *item = v.clone();
        } else {
            if self.sessions.len() == 256 {
                self.sessions.remove(0);
            }
            self.sessions.push(v.clone());
        }
    }

    fn request_status(&mut self, id: &str, ctx: &egui::Context) {
        self.request(Op::Status, json!({"session_id":id}), ctx);
    }

    fn is_service_unavailable_error(&self) -> bool {
        self.error
            .as_ref()
            .is_some_and(|(_, msg)| *msg == Error::ServiceUnavailable.to_string())
    }

    fn poll_interval(&self) -> Duration {
        match self.recording["state"].as_str() {
            Some("stopping") => STOPPING_POLL_INTERVAL,
            Some("running") if !self.open => POLL_INTERVAL,
            Some("running") => RUNNING_POLL_INTERVAL,
            _ => POLL_INTERVAL,
        }
    }

    fn schedule(&mut self, ctx: &egui::Context) {
        // Keep only the recording indicator current on the local tab. Do not
        // reconnect a lost SSH link or fetch hidden packet pages.
        if !self.open && (self.link != Link::Available || !is_active(&self.recording)) {
            return;
        }
        let poll_interval = self.poll_interval();
        if self.ready() && is_active(&self.recording) && self.last_poll.elapsed() >= poll_interval {
            if let Some(id) = string(&self.recording["session_id"]) {
                self.last_poll = Instant::now();
                self.request_status(&id, ctx);
            }
        }
        if self.pending.is_none() {
            if !self.open {
                ctx.request_repaint_after(poll_interval.saturating_sub(self.last_poll.elapsed()));
                return;
            }
            if let Some(last_rx) = self.last_rx {
                let delay = if self.link == Link::Available && is_active(&self.recording) {
                    poll_interval
                        .saturating_sub(self.last_poll.elapsed())
                        .min(Duration::from_secs(1))
                } else {
                    match last_rx.elapsed().as_secs() {
                        0..=59 => Duration::from_secs(1),
                        60..=3599 => Duration::from_secs(60),
                        _ => Duration::from_secs(3600),
                    }
                };
                ctx.request_repaint_after(delay);
            }
        }
    }

    fn clear_packet(&mut self) {
        self.packet = Value::Null;
        self.field = None;
    }

    fn query_rows(&mut self, nav: RowNav, ctx: &egui::Context) {
        if self.session.is_empty() {
            return;
        }
        if !self.ready() {
            if self.pending_is_background_status() {
                self.queued_user_op = Some(QueuedAction::QueryRows(nav));
                ctx.request_repaint();
            }
            return;
        }
        let mut args = json!({"session_id":self.session,"limit":PAGE_LIMIT});
        self.apply_row_filter(&mut args);
        match nav {
            #[cfg(test)]
            RowNav::Previous | RowNav::Next => {
                if self.page.signature != self.row_signature() {
                    return;
                }
                let cursor = match nav {
                    RowNav::Previous => self.page.previous.last().map(Option::as_ref),
                    RowNav::Next => self.page.next.as_ref().map(Some),
                    _ => unreachable!(),
                };
                let Some(cursor) = cursor else {
                    return;
                };
                if let Some(cursor) = cursor {
                    args["after_id"] = json!(cursor);
                }
                if let Some(snapshot) = &self.page.snapshot {
                    args["through_id"] = json!(snapshot);
                }
            }
            RowNav::Latest => {
                let Some(count) = unsigned(&self.status["packets"]) else {
                    return;
                };
                args["after_id"] = json!(count.saturating_sub(PAGE_LIMIT).to_string());
                args["through_id"] = json!(count.to_string());
            }
            RowNav::First => {}
        }
        if nav != RowNav::Latest {
            self.follow_rows = false;
        }
        self.request(Op::Rows(nav), args, ctx);
    }

    fn apply_row_filter(&self, req: &mut Value) {
        if !self.row_start.trim().is_empty() {
            req["start_ns"] = json!(self.row_start.trim());
        }
        if !self.row_end.trim().is_empty() {
            req["end_ns"] = json!(self.row_end.trim());
        }
        let mut filter = serde_json::Map::new();
        for (key, value) in [
            ("protocol", &self.filter_protocol),
            ("source_ip", &self.source_ip),
            ("destination_ip", &self.destination_ip),
            ("source_mac", &self.source_mac),
            ("destination_mac", &self.destination_mac),
        ] {
            if !value.trim().is_empty() {
                filter.insert(key.into(), json!(value.trim()));
            }
        }
        if !filter.is_empty() {
            req["filter"] = Value::Object(filter);
        }
    }

    fn row_signature(&self) -> String {
        [
            self.session.as_str(),
            &self.row_start,
            &self.row_end,
            &self.filter_protocol,
            &self.source_ip,
            &self.destination_ip,
            &self.source_mac,
            &self.destination_mac,
        ]
        .map(str::trim)
        .join("\0")
    }

    #[cfg(test)]
    fn set_relative_range(&mut self) -> Result<(), String> {
        let convert = |input: &str| -> Result<String, String> {
            if input.trim().is_empty() {
                return Ok(String::new());
            }
            let base = unsigned(&self.status["first_ns"]).ok_or("会话尚无带时间戳的包")?;
            let offset = relative_ns(input).ok_or("相对时间应为非负秒数，最多九位小数")?;
            Ok(base
                .checked_add(offset)
                .ok_or("相对时间超出范围")?
                .to_string())
        };
        let start = convert(&self.relative_start)?;
        let end = convert(&self.relative_end)?;
        if let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) {
            if start >= end {
                return Err("结束时间必须大于起始时间".into());
            }
        }
        self.row_start = start;
        self.row_end = end;
        Ok(())
    }
}

fn connection_settings_changed(a: &config::RemoteConfig, b: &config::RemoteConfig) -> bool {
    a.host != b.host
        || a.port != b.port
        || a.agent_bin != b.agent_bin
        || a.state_dir != b.state_dir
        || a.strict_host_key != b.strict_host_key
        || a.ssh_identity != b.ssh_identity
        || a.service_start_command != b.service_start_command
}

fn is_virtual_interface(name: &str) -> bool {
    [
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "cali",
        "podman",
        "tailscale",
        "wg",
        "tun",
        "tap",
        "lo",
        "dummy",
        "kube",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

fn select_preferred_interface(interfaces: &[Value]) -> Option<String> {
    interfaces
        .iter()
        .filter(|item| item["supported"] == true)
        .filter_map(|item| {
            let name = item["name"].as_str().filter(|name| !name.is_empty())?;
            let up = item["state"]
                .as_str()
                .is_some_and(|state| state.eq_ignore_ascii_case("up"));
            let priority = match (is_virtual_interface(name), up, name == "lo") {
                (false, true, _) => 0,
                (false, false, _) => 1,
                (true, true, false) => 2,
                (true, false, false) => 3,
                _ => 4,
            };
            Some((name, priority))
        })
        .min_by_key(|(_, priority)| *priority)
        .map(|(name, _)| name.to_owned())
}

fn is_active(v: &Value) -> bool {
    matches!(v["state"].as_str(), Some("running" | "stopping"))
}

fn unsigned(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).ok())
        .collect::<Option<_>>()
        .unwrap_or_default()
}
fn array(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}
fn string(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}
fn s(v: &Value) -> String {
    if v.is_null() {
        "未知".into()
    } else if let Some(v) = v.as_str() {
        v.to_owned()
    } else {
        v.to_string()
    }
}

fn ssh_connection_error(raw: &str, configured_port: Option<u16>) -> Option<String> {
    let reported_port = raw.lines().find_map(|line| {
        let (_, tail) = line.trim().rsplit_once(" port ")?;
        tail.split_once(':')?.0.parse::<u16>().ok()
    });
    let port = configured_port.or(reported_port);
    if raw.contains("Connection refused") {
        return Some(port.map_or_else(
            || "SSH 连接被拒绝，请确认目标端口已监听".into(),
            |port| format!("SSH 连接被拒绝（端口 {port}），请确认目标端口已监听"),
        ));
    }
    if raw.contains("Operation timed out") || raw.contains("Connection timed out") {
        let port = port?;
        return Some(format!(
            "SSH 连接超时（端口 {port}），请检查目标主机和 SSH 服务"
        ));
    }
    None
}

#[cfg(test)]
fn relative_ns(input: &str) -> Option<u64> {
    let input = input.trim();
    let (whole, frac) = input.split_once('.').unwrap_or((input, ""));
    if whole.is_empty()
        || !whole.bytes().all(|c| c.is_ascii_digit())
        || frac.len() > 9
        || !frac.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let seconds = whole.parse::<u64>().ok()?.checked_mul(1_000_000_000)?;
    let fraction = if frac.is_empty() {
        0
    } else {
        frac.parse::<u64>()
            .ok()?
            .checked_mul(10u64.pow((9 - frac.len()) as u32))?
    };
    seconds.checked_add(fraction)
}

fn number(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    mod close;
    use super::*;
    #[test]
    fn hello_sets_snapshot_capability_only_when_advertised() {
        for (hello, expected) in [
            (json!({"host":"fixture","packet_snapshot":1}), true),
            (json!({"host":"fixture"}), false),
            (json!({"host":"fixture","packet_snapshot":2}), false),
        ] {
            let ctx = egui::Context::default();
            let mut remote = fixture_remote();
            remote.connect(&ctx);
            finish(&mut remote, &ctx, Op::Hello, Ok(hello));
            assert_eq!(remote.packet_snapshot, expected);
        }
    }

    #[test]
    fn selected_time_bounds_reject_missing_reversed_or_wrong_session() {
        let mut remote = Remote {
            source: "remote-host".into(),
            session: "one".into(),
            status: json!({"session_id":"one","interface":"eth0","packets":"1", "first_ns":"10", "last_ns":"10"}),
            ..Remote::default()
        };
        assert_eq!(remote.selected_time_bounds(), Some((10, 10)));
        assert_eq!(remote.selected_ordered_after(), None);
        remote.status["ordered_after"] = json!("0");
        remote.link = Link::Available;
        assert_eq!(remote.selected_ordered_after(), Some(0));
        remote.status["ordered_after"] = json!("2");
        assert_eq!(remote.selected_ordered_after(), None);
        remote.status["ordered_after"] = Value::Null;
        remote.status["last_ns"] = json!("9");
        assert_eq!(remote.selected_time_bounds(), None);
        remote.status["last_ns"] = Value::Null;
        assert_eq!(remote.selected_time_bounds(), None);
        remote.status["last_ns"] = json!("11");
        remote.status["session_id"] = json!("other");
        assert_eq!(remote.selected_time_bounds(), None);
        remote.status["session_id"] = json!("one");
        remote.status["packets"] = json!("0");
        assert_eq!(remote.selected_time_bounds(), None);
    }

    #[test]
    fn initial_feed_offset_limits_only_long_running_sessions() {
        let mut remote = Remote {
            session: "live".into(),
            status: session("live", "running", 200_000),
            ..Remote::from_config(config::RemoteConfig::default())
        };
        assert_eq!(remote.live_tail_frames(), 5_000);
        assert_eq!(remote.initial_feed_offset(200_000), 195_000);
        assert_eq!(remote.initial_feed_offset(5_001), 1);
        assert_eq!(remote.initial_feed_offset(5_000), 0);
        assert_eq!(remote.initial_feed_offset(4_999), 0);

        for state in ["stopped", "stopping", "failed", "interrupted"] {
            remote.status["state"] = json!(state);
            assert_eq!(remote.initial_feed_offset(200_000), 0, "state {state}");
        }
        remote.status = session("other", "running", 200_000);
        assert_eq!(remote.initial_feed_offset(200_000), 0);

        remote.status = session("live", "running", 200_000);
        let mut config = remote.config().clone();
        config.live_tail_frames = 0;
        remote.apply_config(config, false).unwrap();
        assert_eq!(remote.selected_source_state(), Some("running"));
        assert_eq!(remote.live_tail_frames(), 0);
        assert_eq!(remote.initial_feed_offset(200_000), 0);
    }

    #[test]
    fn relative_time_is_exact_and_half_open() {
        assert_eq!(relative_ns("1.000000001"), Some(1_000_000_001));
        for bad in ["-1", "1.0000000001", ".5", "1e4", "18446744074"] {
            assert_eq!(relative_ns(bad), None);
        }
        let mut remote = Remote {
            status: json!({"first_ns":"1700000000000000000"}),
            relative_start: "0.5".into(),
            relative_end: "2".into(),
            ..Remote::default()
        };
        remote.set_relative_range().unwrap();
        assert_eq!(remote.row_start, "1700000000500000000");
        assert_eq!(remote.row_end, "1700000002000000000");
        remote.relative_end = "0.5".into();
        assert!(remote.set_relative_range().is_err());
    }
    fn fixture_remote() -> Remote {
        fn local_only(_: &str, request: Value) -> Reply {
            assert_eq!(request["id"], "1");
            assert_eq!(request["v"], 1);
            Ok(request)
        }
        Remote {
            source: "remote-host".into(),
            link: Link::Available,
            fixture_bridge: Some(local_only),
            ..Remote::default()
        }
    }

    #[test]
    fn terminal_capture_stats_require_same_available_identified_session() {
        let mut r = fixture_remote();
        r.session = "chosen".into();
        r.status = json!({"session_id":"chosen", "interface":"eth0", "state":"stopped",
            "packets":"9", "kernel_dropped":"0", "truncated":"2", "queue_dropped":"648", "peak_queued_frames":"4096",
            "observed_uncommitted":"3", "stop_reason":"requested"});
        assert_eq!(
            r.selected_terminal_capture_stats(),
            Some(RemoteCaptureStats {
                kernel_dropped: Some(0),
                queue_dropped: Some(648),
                peak_queued_frames: Some(4096),
                truncated: Some(2),
                observed_uncommitted: Some(3),
                stop_reason: Some("requested".into())
            })
        );
        r.status.as_object_mut().unwrap().remove("queue_dropped");
        r.status
            .as_object_mut()
            .unwrap()
            .remove("peak_queued_frames");
        r.status["kernel_dropped"] = Value::Null;
        r.status.as_object_mut().unwrap().remove("truncated");
        r.status["observed_uncommitted"] = json!("invalid");
        r.status["stop_reason"] = Value::Null;
        assert_eq!(
            r.selected_terminal_capture_stats(),
            Some(RemoteCaptureStats {
                kernel_dropped: None,
                queue_dropped: None,
                peak_queued_frames: None,
                truncated: None,
                observed_uncommitted: None,
                stop_reason: None
            })
        );
        r.status["session_id"] = json!("other");
        assert_eq!(r.selected_terminal_capture_stats(), None);
        r.status["session_id"] = json!("chosen");
        r.status["state"] = json!("running");
        r.status["queue_dropped"] = json!("3");
        assert_eq!(r.selected_capture_stats().unwrap().queue_dropped, Some(3));
        assert_eq!(r.selected_terminal_capture_stats(), None);
        r.status["state"] = json!("interrupted");
        r.link = Link::Lost;
        assert_eq!(r.selected_terminal_capture_stats(), None);
    }

    fn finish(remote: &mut Remote, ctx: &egui::Context, op: Op, result: Reply) {
        let pending = remote.pending.take().expect("outstanding operation");
        assert_eq!(pending.op, op);
        let outgoing = pending
            .rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(outgoing["op"], op.wire());
        remote.receive(pending, result, ctx);
    }

    fn session(id: &str, state: &str, packets: u64) -> Value {
        json!({
            "session_id":id, "state":state, "interface":"pa21a",
            "packets":packets.to_string(), "started_ns":"1000000000",
            "first_ns":"1000000005", "last_ns":"2000000000", "kernel_dropped":null,
            "project_used_bytes":"24576", "project_quota_bytes":"1048576"
        })
    }

    fn detail() -> Value {
        json!({
            "row":{
                "packet_id":"1", "protocol":"UDP", "captured_len":6, "original_len":6
            },
            "fields":[{"name":"Ethernet destination","offset":0,"len":6,"hex":"010203046986"}],
            "raw_hex":"010203046986"
        })
    }

    #[test]
    fn remote_entry_does_not_fetch_archives_and_reattaches_only_live_sessions() {
        let mut r = fixture_remote();
        let ctx = egui::Context::default();
        let old = session("archive", "stopped", 2_000_000);
        r.refresh_sessions(&ctx);
        finish(&mut r, &ctx, Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})));
        finish(&mut r, &ctx, Op::Sessions { append: false },
            Ok(json!({"sessions":[old],"next_after_session_id":null})));
        assert!(r.pending.is_none());
        assert!(r.needs_first_session() && r.has_recordings());
        assert!(r.selected_source().is_none() && r.session.is_empty());
        let live = session("active", "running", 25);
        r.observe_session(&live, false);
        r.attach_active_session();
        assert_eq!(r.session,"active");
        assert!(!r.needs_first_session());
        r.select_session("archive");
        r.attach_active_session();
        assert_eq!(r.session,"archive");
        assert_eq!(number(&r.status["packets"]),2_000_000);
        assert!(r.pending_start.is_none());
    }

    #[test]
    fn no_capability_keeps_old_recordings_browsable_and_skips_empty_start() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::custom(r.config.clone());
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        finish(&mut r, &ctx, Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}],
                      "capture_permission":"missing_net_raw"})));
        finish(&mut r, &ctx, Op::Sessions { append: false },
            Ok(json!({"sessions":[session("previous", "stopped", 42)],"next_after_session_id":null})));
        assert!(r.pending.is_none() && r.pending_start.is_none());
        assert_eq!(r.sessions.len(), 1);
        assert!(r.source_status().contains("可查看录制"));
        assert!(r.capture_permission_diagnostic().is_some());

        r.begin_listening(&ctx);
        finish(&mut r, &ctx, Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})));
        finish(&mut r, &ctx, Op::Sessions {append:false},
            Ok(json!({"sessions":[], "next_after_session_id":null})));
        assert_eq!(r.pending.as_ref().unwrap().op, Op::Start);
    }

    #[test]
    fn formal_listen_requires_selection_and_scans_before_single_start() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.begin_listening(&ctx);
        assert!(r.pending.is_none());
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        r.begin_listening(&ctx);
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})),
        );
        finish(
            &mut r,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({"sessions":[],"next_after_session_id":null})),
        );
        assert_eq!(r.pending.as_ref().unwrap().op, Op::Start);
        assert_eq!(r.pending.as_ref().unwrap().args["interface"], "eth0");
        let id = r.pending.as_ref().unwrap().args["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        finish(
            &mut r,
            &ctx,
            Op::Start,
            Err(Error::Remote {
                code: "permission_denied".into(),
                message: "no capability".into(),
            }),
        );
        assert!(r.pending.is_none());
        assert!(r.pending_start.is_none());
        assert!(r.error.as_ref().unwrap().1.contains("permission_denied"));
        assert!(!id.is_empty());
    }

    #[test]
    fn listen_feedback_distinguishes_setup_permission_and_uncertain_requests() {
        let mut r = fixture_remote();
        for (op, code, expected) in [
            (Op::ServiceStart, "unit_missing", "尚未部署"),
            (Op::ServiceStart, "start_permission", "尚未授予"),
            (Op::Start, "permission_denied", "采集权限"),
        ] {
            r.error = Some((op, code.into()));
            assert!(r.listen_feedback().unwrap().contains(expected));
        }
        r.pending_start = Some(("eth0".into(), "id".into()));
        assert!(r.listen_feedback().unwrap().contains("重试同一请求"));
    }

    #[test]
    fn connected_formal_bridge_supports_other_valid_hosts() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.host = "other-host".into();
        r.source = r.host.clone();
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        assert_eq!(r.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));
    }

    #[test]
    fn formal_boot_is_explicit_and_lost_receipt_never_starts_capture() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.link = Link::Lost;
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        assert_eq!(r.pending.as_ref().unwrap().op, Op::ServiceStart);
        finish(
            &mut r,
            &ctx,
            Op::ServiceStart,
            Err(Error::Transport("receipt lost".into())),
        );
        assert!(r.pending.is_none());
        assert!(!r.one_click);
        assert!(r.pending_start.is_none());
        assert!(r.error.as_ref().unwrap().1.contains("receipt lost"));
    }

    #[test]
    fn formal_boot_success_reconnects_and_discovers_before_capture() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.link = Link::Lost;
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        finish(&mut r, &ctx, Op::ServiceStart, Ok(json!({})));
        finish(&mut r, &ctx, Op::Hello, Ok(json!({"host":"remote-host"})));
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})),
        );
        finish(
            &mut r,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({"sessions":[],"next_after_session_id":null})),
        );
        assert_eq!(r.pending.as_ref().unwrap().op, Op::Start);
        assert_eq!(r.pending.as_ref().unwrap().args["interface"], "eth0");
    }

    #[test]
    fn discovery_without_click_never_starts_service_or_capture() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.connect(&ctx);
        finish(&mut r, &ctx, Op::Hello, Err(Error::ServiceUnavailable));
        assert_eq!(r.pending.as_ref().unwrap().op, Op::HostInterfaces);
        finish(
            &mut r,
            &ctx,
            Op::HostInterfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})),
        );
        assert!(r.pending.is_none());
        assert!(r.interface.is_empty());
        assert!(r.pending_start.is_none());
    }

    #[test]
    fn discovery_skips_legacy_rows_only_when_range_is_advertised() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.link = Link::Available;
        remote.session = "existing".into();
        remote.status = json!({"session_id":"existing", "packets":"3", "interface":"eth0"});
        remote.range_view_version = 1;
        remote.continue_discovery(&ctx);
        assert!(remote.pending.is_none());
        remote.range_view_version = 0;
        remote.continue_discovery(&ctx);
        assert_eq!(
            remote.pending.as_ref().map(|p| p.op),
            Some(Op::Rows(RowNav::First))
        );
    }

    #[test]
    fn one_click_uses_preview_and_preserves_formal_workspace() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::Official;
        remote.start_preview_recording(&ctx);
        assert!(remote.link == Link::Available);
        assert_eq!(remote.profile, Profile::Official);
        assert!(remote.pending.is_none());

        remote.link = Link::Lost;
        remote.start_preview_recording(&ctx);
        assert!(remote.link == Link::Connecting);
        assert_eq!(remote.profile, Profile::PreviewV4);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
        finish(
            &mut remote,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"remote-host","capture_interfaces":["pa21a"]})),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"pa21a","supported":true}]})),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({"sessions":[],"next_after_session_id":null})),
        );
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Start));
        assert_eq!(remote.pending.as_ref().unwrap().args["interface"], "pa21a");
        assert!(remote.pending_start.is_some());
    }

    #[test]
    fn one_click_start_notice_clears_on_confirmed_start_and_stop() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::PreviewV4;
        remote.pending_start = Some(("pa21a".into(), "own".into()));
        remote.notice = Some("正在开始 v4 隔离录制".into());
        remote.request(
            Op::Start,
            json!({"interface":"pa21a", "session_id":"own"}),
            &ctx,
        );
        finish(
            &mut remote,
            &ctx,
            Op::Start,
            Ok(session("own", "running", 0)),
        );
        assert!(remote.pending_start.is_none());
        assert!(remote.notice.is_none());
        remote.request(Op::Stop, json!({"session_id":"own"}), &ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Stop,
            Ok(session("own", "stopped", 12)),
        );
        assert_eq!(remote.recording["state"], "stopped");
        assert!(remote.notice.is_none());
    }

    #[test]
    fn resolved_start_status_clears_only_its_transient_notice() {
        for (notice, expected) in [
            ("正在开始 v4 隔离录制", None),
            ("正在开始监听…", None),
            ("录制请求结果待确认，正在核对原会话", None),
            ("已取消保存", Some("已取消保存")),
        ] {
            let ctx = egui::Context::default();
            let mut remote = fixture_remote();
            remote.profile = Profile::PreviewV4;
            remote.pending_start = Some(("pa21a".into(), "own".into()));
            remote.notice = Some(notice.into());
            remote.request_status("own", &ctx);
            finish(
                &mut remote,
                &ctx,
                Op::Status,
                Ok(session("own", "running", 0)),
            );
            assert!(remote.pending_start.is_none());
            assert_eq!(remote.notice.as_deref(), expected);
        }
    }

    #[test]
    fn one_click_scans_all_pages_and_attaches_existing_active_session() {
        for state in ["running", "stopping"] {
            let ctx = egui::Context::default();
            let mut remote = fixture_remote();
            remote.profile = Profile::Official;
            remote.link = Link::Lost;
            remote.start_preview_recording(&ctx);
            finish(
                &mut remote,
                &ctx,
                Op::Hello,
                Ok(json!({"host":"remote-host","capture_interfaces":["pa21a"]})),
            );
            finish(
                &mut remote,
                &ctx,
                Op::Interfaces,
                Ok(json!({"interfaces":[{"name":"pa21a","supported":true}]})),
            );
            finish(
                &mut remote,
                &ctx,
                Op::Sessions { append: false },
                Ok(json!({"sessions":[session("a","stopped",0)],"next_after_session_id":"a"})),
            );
            assert_eq!(
                remote.pending.as_ref().map(|p| p.op),
                Some(Op::Sessions { append: true })
            );
            finish(
                &mut remote,
                &ctx,
                Op::Sessions { append: true },
                Ok(json!({"sessions":[session("z",state,0)],"next_after_session_id":null})),
            );
            assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));
            assert_eq!(remote.pending.as_ref().unwrap().args["session_id"], "z");
            assert!(remote.pending_start.is_none());
            assert_eq!(remote.session, "z");
        }
    }

    #[test]
    fn preview_rejects_unverified_hello_and_mismatched_mutation_results() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::PreviewV4;
        remote.link = Link::Connecting;
        remote.one_click = true;
        remote.receive(
            Pending {
                op: Op::Hello,
                args: json!({}),
                rx: mpsc::sync_channel(1).1,
            },
            Ok(json!({"host":"remote-host","capture_interfaces":["pa21a","eth0"]})),
            &ctx,
        );
        assert!(remote.link == Link::Lost);
        assert!(remote.pending.is_none());
        assert!(!remote.one_click);

        remote.link = Link::Available;
        remote.pending_start = Some(("pa21a".into(), "expected".into()));
        remote.receive(
            Pending {
                op: Op::Start,
                args: json!({"session_id":"expected"}),
                rx: mpsc::sync_channel(1).1,
            },
            Ok(session("wrong", "running", 0)),
            &ctx,
        );
        assert_eq!(remote.pending_start.as_ref().unwrap().1, "expected");
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));
        assert_eq!(
            remote.pending.as_ref().unwrap().args["session_id"],
            "expected"
        );
        let mut wrong_interface = session("expected", "running", 0);
        wrong_interface["interface"] = json!("eth0");
        finish(&mut remote, &ctx, Op::Status, Ok(wrong_interface));
        assert!(remote.pending_start.is_some());
        assert!(remote.pending.is_none());
    }

    #[test]
    fn preview_one_click_fails_closed_on_incomplete_session_list() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::PreviewV4;
        remote.one_click = true;
        remote.discovery = true;
        remote.receive(
            Pending {
                op: Op::Sessions { append: false },
                args: json!({}),
                rx: mpsc::sync_channel(1).1,
            },
            Ok(json!({"sessions":[]})),
            &ctx,
        );
        assert!(!remote.one_click);
        assert!(!remote.discovery);
        assert!(remote.pending_start.is_none());
        assert!(remote.pending.is_none());
        assert!(remote
            .error
            .as_ref()
            .is_some_and(|(_, msg)| msg.contains("未开始录制")));
    }

    #[test]
    fn reconnect_checks_the_same_active_session_outside_first_page_and_keeps_details() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("current", "running", 130), true);
        remote.last_rx = Some(Instant::now());
        remote.page.snapshot = Some("130".into());
        remote.page.next = Some("121".into());
        remote.packet = detail();
        remote.field = Some(0);
        remote.disconnect();
        assert!(remote.link == Link::Disconnected);
        assert_eq!(remote.session, "current");
        assert!(is_active(&remote.recording));
        assert!(!remote.request(Op::Stop, json!({"session_id":"current"}), &ctx));

        remote.connect(&ctx);
        finish(&mut remote, &ctx, Op::Hello, Ok(json!({"host":"remote-host"})));
        finish(
            &mut remote,
            &ctx,
            Op::Interfaces,
            Ok(json!({
                "interfaces":[{"name":"pa21a","supported":true}]
            })),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({
                "sessions":[session("archived", "stopped", 300)], "next_after_session_id":"archived"
            })),
        );
        assert_eq!(
            remote.pending.as_ref().unwrap().args["session_id"],
            "current"
        );
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("current", "running", 160)),
        );
        assert!(remote.ready());
        assert_eq!(remote.session, "current");
        assert_eq!(remote.status["packets"], "160");
        assert_eq!(remote.page.snapshot.as_deref(), Some("130"));
        assert_eq!(remote.page.next.as_deref(), Some("121"));
        assert_eq!(remote.packet, detail());
        assert_eq!(remote.field, Some(0));
        assert!(remote.recording_checked.is_some());
        assert!(remote.last_rx.is_some());
    }

    #[test]
    fn active_recording_is_independent_from_history_and_transport_age() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("live", "running", 20), true);
        remote.upsert_session(&session("old", "stopped", 42));
        remote.select_session("old");
        remote.open = true;
        remote.last_poll = Instant::now() - Duration::from_secs(12);
        remote.schedule(&ctx);
        remote.schedule(&ctx);
        assert_eq!(remote.pending.as_ref().unwrap().args["session_id"], "live");
        assert!(!remote.request(Op::Stop, json!({"session_id":"old"}), &ctx));
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("live", "running", 30)),
        );
        assert_eq!(remote.session, "old");
        assert_eq!(remote.status["packets"], "42");
        assert_eq!(remote.recording["packets"], "30");
        assert!(remote.ready());

        remote.request_status("live", &ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Err(Error::Transport("SSH 超时".into())),
        );
        assert!(remote.link == Link::Lost);
        assert_eq!(remote.recording["state"], "running");
        assert_eq!(remote.status["state"], "stopped");
        assert!(remote.last_rx.is_some());
        remote.schedule(&ctx);
        assert!(remote.pending.is_none());
    }

    #[test]
    fn cancelled_view_ignores_already_arrived_hello_and_stop_replies() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.connect(&ctx);
        assert!(remote.link == Link::Connecting);
        remote.disconnect();
        remote.poll(&ctx);
        assert!(remote.link == Link::Disconnected);
        assert!(remote.pending.is_none());

        remote.link = Link::Available;
        remote.observe_session(&session("running", "running", 12), true);
        remote.request(Op::Stop, json!({"session_id":"running"}), &ctx);
        remote.disconnect();
        remote.poll(&ctx);
        assert!(remote.link == Link::Disconnected);
        assert!(remote.pending.is_none());
        assert_eq!(remote.recording["state"], "running");
        assert_eq!(remote.session, "running");
    }

    #[test]
    fn pending_start_uses_one_id_and_reconnect_discovers_it_without_another_start() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.pending_start = Some(("pa21a".into(), "new".into()));
        remote.request(
            Op::Start,
            json!({"session_id":"new","interface":"pa21a"}),
            &ctx,
        );
        assert!(!remote.request(Op::Start, json!({"session_id":"other"}), &ctx));
        finish(
            &mut remote,
            &ctx,
            Op::Start,
            Err(Error::Transport("SSH 超时".into())),
        );
        assert_eq!(remote.pending_start.as_ref().unwrap().1, "new");
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
        finish(&mut remote, &ctx, Op::Hello, Ok(json!({"host":"remote-host"})));
        finish(
            &mut remote,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[]})),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({
                "sessions":[session("new", "running", 0)], "next_after_session_id":null
            })),
        );
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));
        assert_eq!(remote.pending.as_ref().unwrap().args["session_id"], "new");
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("new", "running", 0)),
        );
        assert!(remote.pending.is_none());
        assert!(remote.pending_start.is_none());
        assert_eq!(remote.session, "new");
    }

    #[test]
    fn row_navigation_keeps_the_snapshot_across_empty_pages_and_failed_reloads() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("live", "running", 380), true);
        remote.query_rows(RowNav::First, &ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::First),
            Ok(json!({
                "rows":[], "next_after_id":"128", "snapshot_last_id":"300"
            })),
        );
        remote.query_rows(RowNav::Next, &ctx);
        let args = &remote.pending.as_ref().unwrap().args;
        assert_eq!(args["after_id"], "128");
        assert_eq!(args["through_id"], "300");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Next),
            Ok(json!({
                "rows":[{"packet_id":"129"}], "next_after_id":"256", "snapshot_last_id":"300"
            })),
        );
        remote.query_rows(RowNav::Previous, &ctx);
        let args = &remote.pending.as_ref().unwrap().args;
        assert_eq!(args["after_id"], Value::Null);
        assert_eq!(args["through_id"], "300");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Previous),
            Err(Error::Remote {
                code: "busy".into(),
                message: "retry".into(),
            }),
        );
        assert_eq!(remote.page.cursor.as_deref(), Some("128"));
        assert_eq!(remote.page.rows[0]["packet_id"], "129");
        assert_eq!(remote.page.previous, vec![None]);

        remote.filter_protocol = "UDP".into();
        remote.query_rows(RowNav::Next, &ctx);
        assert!(remote.pending.is_none());
        remote.query_rows(RowNav::Latest, &ctx);
        let args = &remote.pending.as_ref().unwrap().args;
        assert_eq!(args["after_id"], "252");
        assert_eq!(args["through_id"], "380");
        assert_eq!(args["filter"]["protocol"], "UDP");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Latest),
            Ok(json!({
                "rows":[], "next_after_id":"320", "snapshot_last_id":"380"
            })),
        );
        remote.query_rows(RowNav::Next, &ctx);
        assert_eq!(remote.pending.as_ref().unwrap().args["through_id"], "380");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Next),
            Ok(json!({
                "rows":[], "next_after_id":null, "snapshot_last_id":"380"
            })),
        );
        assert!(remote.page.latest);
    }

    #[test]
    fn ssh_alias_cannot_become_an_option_or_shell_expression() {
        assert!(valid_host("remote-host"));
        assert!(valid_host("user@host.example"));
        assert!(valid_host("::1"));
        assert!(valid_host("2001:db8::1"));
        assert!(valid_host("root@fe80::1"));
        for invalid in [
            "",
            "-F",
            ":::",
            "host;touch /tmp/x",
            "host name",
            "$(id)",
            "host\n",
        ] {
            assert!(!valid_host(invalid));
        }
    }

    #[test]
    fn disconnect_immediately_clears_pending_and_ignores_stale_reply() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.connect(&ctx);
        assert!(remote.pending.is_some());
        let old_seq = remote.request_seq;
        let (stale_tx, stale_rx) = mpsc::sync_channel(1);
        remote.pending.as_mut().unwrap().rx = stale_rx;
        remote.disconnect();
        // Unlocked immediately before poll().
        assert!(remote.pending.is_none());
        assert_eq!(remote.link, Link::Disconnected);
        assert_ne!(remote.request_seq, old_seq);
        // Late reply on old channel is silently dropped.
        assert!(stale_tx.try_send(Ok(json!({"host": "late"}))).is_err());
        remote.poll(&ctx);
        assert_eq!(remote.link, Link::Disconnected);
        assert!(remote.pending.is_none());
    }
    #[test]
    fn query_uses_explicit_half_open_bounds_and_combined_filters() {
        let remote = Remote {
            row_start: "100".into(),
            row_end: "200".into(),
            source_ip: "192.0.2.1".into(),
            filter_protocol: "ICMP".into(),
            ..Remote::default()
        };
        let mut q = json!({"session_id":"s", "limit":128});
        remote.apply_row_filter(&mut q);
        assert_eq!(q["start_ns"], "100");
        assert_eq!(q["end_ns"], "200");
        assert_eq!(
            q["filter"],
            json!({"source_ip":"192.0.2.1", "protocol":"ICMP"})
        );
    }

    #[test]
    fn apply_config_invalidates_session_on_connection_change_but_keeps_auto_connect_only_toggle() {
        let ctx = egui::Context::default();
        let base_cfg = config::RemoteConfig {
            host: "remote-host".into(),
            port: Some(22),
            agent_bin: "/opt/pa/agent".into(),
            state_dir: "/var/run/pa-a".into(),
            strict_host_key: false,
            auto_connect: false,
            live_tail_frames: config::DEFAULT_LIVE_TAIL_FRAMES,
            ssh_identity: String::new(),
            service_start_command: String::new(),
        };
        let make_connected = || {
            let mut remote = Remote::from_config(base_cfg.clone());
            remote.fixture_bridge = fixture_remote().fixture_bridge;
            remote.source = "remote-host".into();
            remote.server = "remote-host-srv".into();
            remote.link = Link::Available;
            remote.range_view_version = 1;
            remote.interfaces = vec![json!({"name":"eth0","supported":true})];
            remote.interface = "eth0".into();
            remote.observe_session(&session("live-a", "running", 42), true);
            remote.upsert_session(&session("live-a", "running", 42));
            remote
        };

        // Toggling auto_connect alone does not disrupt the active session.
        let mut remote = make_connected();
        let old_profile = remote.profile;
        let mut auto_only = base_cfg.clone();
        auto_only.auto_connect = true;
        remote.apply_config(auto_only, false).unwrap();
        assert_eq!(remote.link, Link::Available);
        assert_eq!(remote.profile, old_profile);
        assert!(remote.selected_source().is_some());
        assert!(remote.config().auto_connect);

        // Changing any connection-relevant field disconnects and invalidates session state
        // before applying the new profile so no worker/feed/client is split across two profiles.
        let mutations: [(&str, Box<dyn Fn(&mut config::RemoteConfig)>); 7] = [
            ("host", Box::new(|c| c.host = "other-host".into())),
            ("port", Box::new(|c| c.port = Some(2222))),
            (
                "agent_bin",
                Box::new(|c| c.agent_bin = "/opt/pa/agent-v2".into()),
            ),
            (
                "state_dir",
                Box::new(|c| c.state_dir = "/var/run/pa-b".into()),
            ),
            ("strict_host_key", Box::new(|c| c.strict_host_key = true)),
            (
                "ssh_identity",
                Box::new(|c| c.ssh_identity = "/home/analyst/.ssh/id_ed25519".into()),
            ),
            (
                "service_start_command",
                Box::new(|c| c.service_start_command = "systemctl start pa-agent".into()),
            ),
        ];

        for (label, mutate) in mutations {
            let mut remote = make_connected();
            remote.request_status("live-a", &ctx);
            assert!(remote.pending.is_some());
            let (stale_tx, stale_rx) = mpsc::sync_channel(1);
            remote.pending.as_mut().unwrap().rx = stale_rx;

            let mut updated = base_cfg.clone();
            mutate(&mut updated);
            assert!(remote.apply_config(updated.clone(), false).is_err());
            assert_eq!(remote.config(), &base_cfg);
            assert!(remote.selected_source().is_some());
            remote.observe_session(&session("live-a","stopped",42), false);
            remote.apply_config(updated.clone(), false).unwrap();

            assert_eq!(remote.link, Link::Disconnected, "field {label}");
            assert!(remote.client.is_none(), "field {label}");
            assert!(remote.pending.is_none(), "field {label}");
            assert!(remote.source.is_empty(), "field {label}");
            assert!(remote.session.is_empty(), "field {label}");
            assert!(remote.status.is_null(), "field {label}");
            assert!(remote.recording.is_null(), "field {label}");
            assert!(remote.interfaces.is_empty(), "field {label}");
            assert!(remote.sessions.is_empty(), "field {label}");
            assert!(remote.selected_source().is_none(), "field {label}");
            assert!(remote.start_range_view().is_err(), "field {label}");
            assert!(remote.start_feed(&ctx, 0).is_err(), "field {label}");
            assert_eq!(remote.config(), &updated, "field {label}");
            assert_eq!(
                remote.profile.config().as_ref(),
                Some(&updated),
                "field {label}"
            );
            assert!(stale_tx
                .try_send(Ok(json!({"session_id":"live-a"})))
                .is_err());
            remote.poll(&ctx);
            assert_eq!(remote.link, Link::Disconnected, "field {label}");
        }
    }

    #[test]
    fn start_service_now_syncs_host_and_auto_reconnects_without_starting_capture() {
        let ctx = egui::Context::default();
        let mut remote = Remote::from_config(config::RemoteConfig {
            host: "lab-box".into(),
            ..config::RemoteConfig::default()
        });
        remote.fixture_bridge = fixture_remote().fixture_bridge;
        remote.link = Link::Lost;
        remote.error = Some((Op::Hello, Error::ServiceUnavailable.to_string()));
        assert!(remote.can_start_service());
        assert!(remote.source.is_empty());

        remote.start_service_now(&ctx);
        assert_eq!(remote.source, "lab-box");
        assert_eq!(remote.link, Link::Connecting);
        assert_eq!(
            remote.pending.as_ref().map(|p| p.op),
            Some(Op::ServiceStart)
        );
        assert!(remote.error.is_none());
        assert_eq!(remote.notice.as_deref(), Some("正在启动远端采集服务…"));
        assert!(!remote.one_click);

        finish(&mut remote, &ctx, Op::ServiceStart, Ok(json!({})));
        assert_eq!(remote.link, Link::Connecting);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));

        finish(&mut remote, &ctx, Op::Hello, Ok(json!({"host":"lab-box"})));
        assert_eq!(remote.link, Link::Available);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));

        finish(
            &mut remote,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[
                {"name":"lo","state":"up","supported":true},
                {"name":"ens3","state":"up","supported":true}
            ]})),
        );
        assert_eq!(remote.interface, "ens3");
        assert_eq!(
            remote.pending.as_ref().map(|p| p.op),
            Some(Op::Sessions { append: false })
        );

        finish(
            &mut remote,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({"sessions":[],"next_after_session_id":null})),
        );
        assert!(remote.pending.is_none());
        assert!(remote.pending_start.is_none());
        assert_eq!(remote.link, Link::Available);
    }

    #[test]
    fn interfaces_auto_selects_best_nic_by_priority_and_respects_existing_or_one_click() {
        let ctx = egui::Context::default();

        // 1. Prefer an up physical NIC over supported virtual NICs.
        let mut r = fixture_remote();
        r.request(Op::Interfaces, json!({}), &ctx);
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[
                {"name":"lo","state":"up","supported":true},
                {"name":"docker0","state":"up","supported":true},
                {"name":"vethda61","state":"up","supported":true},
                {"name":"eth0","state":"down","supported":true},
                {"name":"tun0","state":"up","supported":false},
                {"name":"ens121f0","state":"up","supported":true}
            ]})),
        );
        assert_eq!(r.interface, "ens121f0");

        // 2. Prefer even a down physical NIC over an up virtual NIC.
        let mut r = fixture_remote();
        r.request(Op::Interfaces, json!({}), &ctx);
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[
                {"name":"lo","state":"up","supported":true},
                {"name":"docker0","state":"up","supported":true},
                {"name":"eth0","state":"down","supported":true}
            ]})),
        );
        assert_eq!(r.interface, "eth0");

        // 3. Fallback to supported loopback if no other supported NIC exists.
        let mut r = fixture_remote();
        r.request(Op::Interfaces, json!({}), &ctx);
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[
                {"name":"tun0","state":"up","supported":false},
                {"name":"lo","state":"unknown","supported":true}
            ]})),
        );
        assert_eq!(r.interface, "lo");

        // 4. Preserve user's existing valid selection.
        let mut r = fixture_remote();
        r.interface = "eth0".into();
        r.request(Op::Interfaces, json!({}), &ctx);
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[
                {"name":"ens3","state":"up","supported":true},
                {"name":"eth0","state":"down","supported":true}
            ]})),
        );
        assert_eq!(r.interface, "eth0");
    }

    #[test]
    fn host_interfaces_failure_does_not_clobber_service_unavailable_error() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.connect(&ctx);
        finish(&mut r, &ctx, Op::Hello, Err(Error::ServiceUnavailable));
        assert_eq!(r.pending.as_ref().map(|p| p.op), Some(Op::HostInterfaces));
        assert_eq!(
            r.error_message(),
            Some(Error::ServiceUnavailable.to_string().as_str())
        );

        finish(
            &mut r,
            &ctx,
            Op::HostInterfaces,
            Err(Error::Transport("无法读取远端宿主网卡".into())),
        );
        assert_eq!(
            r.error_message(),
            Some(Error::ServiceUnavailable.to_string().as_str())
        );
        assert_eq!(r.source_status(), "远端服务不可用或尚未启动");
    }

    #[test]
    fn active_and_stopping_recordings_use_responsive_poll_intervals() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.open = true;

        // Idle uses 3s poll interval.
        assert_eq!(r.poll_interval(), POLL_INTERVAL);

        // Running uses 180ms poll interval.
        r.observe_session(&session("live", "running", 10), true);
        assert_eq!(r.poll_interval(), RUNNING_POLL_INTERVAL);
        r.last_poll = Instant::now() - Duration::from_millis(80);
        r.schedule(&ctx);
        assert!(r.pending.is_none());
        r.last_poll = Instant::now() - Duration::from_millis(200);
        r.schedule(&ctx);
        assert_eq!(r.pending.as_ref().map(|p| p.op), Some(Op::Status));
        finish(
            &mut r,
            &ctx,
            Op::Status,
            Ok(session("live", "stopping", 15)),
        );

        // Stopping uses 250ms poll interval.
        assert_eq!(r.poll_interval(), STOPPING_POLL_INTERVAL);
        r.last_poll = Instant::now() - Duration::from_millis(100);
        r.schedule(&ctx);
        assert!(r.pending.is_none());
        r.last_poll = Instant::now() - Duration::from_millis(300);
        r.schedule(&ctx);
        assert_eq!(r.pending.as_ref().map(|p| p.op), Some(Op::Status));
    }

    #[test]
    fn service_start_and_permission_denied_errors_surface_actionable_details() {
        let ctx = egui::Context::default();
        let mut r = Remote::from_config(config::RemoteConfig {
            host: "lab-box".into(),
            agent_bin: "/opt/custom/protocol-analyzer-agent".into(),
            ..config::RemoteConfig::default()
        });
        r.fixture_bridge = fixture_remote().fixture_bridge;

        r.start_service_now(&ctx);
        finish(
            &mut r,
            &ctx,
            Op::ServiceStart,
            Err(Error::Transport(
                "远端采集服务启动失败：远端状态目录权限不符合要求（0700）".into(),
            )),
        );
        assert_eq!(
            r.listen_feedback(),
            Some("远端采集服务启动失败：远端状态目录权限不符合要求（0700）")
        );

        r.link = Link::Available;
        r.source = "lab-box".into();
        r.request(
            Op::Start,
            json!({"interface":"eth0","session_id":"s1"}),
            &ctx,
        );
        finish(
            &mut r,
            &ctx,
            Op::Start,
            Err(Error::Remote {
                code: "permission_denied".into(),
                message: "AF_PACKET capture requires permission".into(),
            }),
        );
        let feedback = r.listen_feedback().unwrap();
        assert!(feedback.contains("采集权限"));
        assert_eq!(
            r.capture_permission_diagnostic().as_deref(),
            Some("Linux · AF_PACKET · 缺少网卡采集权限 (CAP_NET_RAW) · /opt/custom/protocol-analyzer-agent")
        );
        let error = r.error.clone().unwrap().1;
        r.error = Some((Op::Hello, error.clone()));
        assert_eq!(r.capture_permission_diagnostic(), None);
        r.error = Some((Op::Start, error));
        r.profile = Profile::Official;
        assert_eq!(r.capture_permission_diagnostic(), None);
    }

    #[test]
    fn restart_service_reconnects_and_discovers_without_starting_capture() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::custom(remote.config.clone());

        remote.restart_service_now(&ctx);
        assert_eq!(remote.pending.as_ref().unwrap().op, Op::ServiceRestart);
        assert_eq!(remote.source_status(), "正在重启远端服务");
        remote.poll(&ctx);
        assert_eq!(remote.pending.as_ref().unwrap().op, Op::Hello);
        remote.poll(&ctx);
        assert!(remote.is_connected());
        assert_eq!(remote.pending.as_ref().unwrap().op, Op::Interfaces);
        assert!(!remote.one_click);
        assert!(remote.pending_start.is_none());
    }

    #[test]
    fn switch_profile_disconnects_resets_and_connects_to_new_host_tag() {
        let ctx = egui::Context::default();
        let mut store = config::RemoteConfigStore::from_single(config::RemoteConfig {
            host: "remote-host".into(),
            ..Default::default()
        });
        let second_id = store.add_profile(
            "capture-node".into(),
            config::RemoteConfig {
                host: "analyst@198.51.100.10".into(),
                port: Some(2201),
                live_tail_frames: 20_000,
                agent_bin: "pa-agent".into(),
                state_dir: "State Folder".into(),
                ..config::RemoteConfig::default()
            },
        );
        store
            .set_target_os(&second_id, Some(config::RemoteTargetOs::Windows))
            .unwrap();
        store.select_profile("default");
        let mut remote = Remote::from_store(store);
        remote.fixture_bridge = fixture_remote().fixture_bridge;
        remote.link = Link::Available;
        remote.source = "remote-host".into();
        remote.observe_session(&session("old-session", "running", 42), true);
        assert_eq!(remote.active_profile_id(), "default");
        assert_eq!(remote.active_profile_tag(), "remote-host");
        assert_eq!(remote.live_tail_frames(), config::DEFAULT_LIVE_TAIL_FRAMES);

        remote
            .save_profile_store(remote.config_store().clone())
            .unwrap();
        remote.request_profile_switch(&second_id, &ctx);
        assert!(remote.close_check.is_some());
        assert_eq!(remote.active_profile_id(),"default");
        close::confirm_switch(&mut remote, &ctx);
        assert_eq!(remote.active_profile_id(), second_id);
        assert_eq!(remote.active_profile_tag(), "capture-node");
        assert_eq!(remote.configured_host(), "analyst@198.51.100.10");
        assert_eq!(remote.config().port, Some(2201));
        assert_eq!(remote.live_tail_frames(), 20_000);
        assert!(remote.session.is_empty());
        assert!(remote.recording.is_null());
        assert_eq!(remote.link, Link::Connecting);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
        let target_profile = Profile::custom_profile(remote.store.active_remote_profile());
        assert_eq!(remote.profile, target_profile);

        let mut first_connection = Remote::from_store(remote.store.clone());
        assert_eq!(first_connection.profile, target_profile);
        first_connection.error = Some((Op::Start, Error::Remote {
            code: "permission_denied".into(),
            message: "insufficient permissions".into(),
        }.to_string()));
        assert!(first_connection.capture_permission_diagnostic().is_none());
        assert!(first_connection.listen_feedback().unwrap().contains("Windows"));
        first_connection.error = None;
        first_connection.fixture_bridge = remote.fixture_bridge;
        first_connection.connect_now(&ctx);
        assert_eq!(
            first_connection.pending.as_ref().map(|p| p.op),
            Some(Op::Hello)
        );
        assert_eq!(first_connection.profile, target_profile);

        finish(
            &mut remote,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"capture-node-srv","max_frames":1024,"frames_b64":1})),
        );
        assert_eq!(remote.link, Link::Available);
        assert_eq!(remote.max_frames, 1024);
        assert!(remote.frames_b64);
    }

    #[test]
    fn hello_clamps_max_frames_at_2048_and_parses_frames_b64() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.connect(&ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"fixture","max_frames":4096,"frames_b64":1,"export_b64_max":1048576})),
        );
        assert_eq!(remote.max_frames, 2048);
        assert!(remote.frames_b64);
        assert!(remote.export_b64);

        let mut legacy = fixture_remote();
        legacy.connect(&ctx);
        finish(
            &mut legacy,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"fixture","max_frames":256})),
        );
        assert_eq!(legacy.max_frames, 256);
        assert!(!legacy.frames_b64);
        assert!(!legacy.export_b64);
    }

    #[test]
    fn background_status_poll_keeps_interactive_ready_and_queues_stop() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("rec-1", "running", 12), true);
        remote.request_status("rec-1", &ctx);

        // Background status poll must NOT disable interactive buttons or mark user_busy.
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));
        assert!(!remote.discovery);
        assert!(remote.pending_is_background_status());
        assert!(remote.interactive_ready());
        assert!(!remote.user_busy());

        // Discovery status poll IS user-visible busy.
        remote.discovery = true;
        assert!(!remote.pending_is_background_status());
        assert!(!remote.interactive_ready());
        assert!(remote.user_busy());
        remote.discovery = false;

        // Clicking stop during an in-flight background status poll queues it instead of dropping.
        remote.stop_capture("rec-1".into(), &ctx);
        assert!(remote.queued_user_op.is_some());
        assert!(!remote.interactive_ready());
        assert!(remote.user_busy());
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));

        // Completing the background status immediately dispatches the queued Op::Stop.
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("rec-1", "running", 15)),
        );
        assert!(remote.queued_user_op.is_none());
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Stop));
        assert_eq!(remote.pending.as_ref().unwrap().args["session_id"], "rec-1");
        assert!(remote.user_busy());
        assert!(!remote.interactive_ready());

        finish(
            &mut remote,
            &ctx,
            Op::Stop,
            Ok(session("rec-1", "stopping", 15)),
        );
        assert!(remote.pending.is_none());
        assert!(remote.interactive_ready());
        assert!(!remote.user_busy());
    }

    #[test]
    fn disconnect_clears_queued_user_op() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("rec-1", "running", 12), true);
        remote.request_status("rec-1", &ctx);
        remote.refresh_sessions(&ctx);
        assert!(remote.queued_user_op.is_some());
        remote.disconnect();
        assert!(remote.queued_user_op.is_none());
    }

    #[test]
    fn hello_parses_frames_head_and_on_demand_mode_toggles_max_bytes() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        assert!(remote.on_demand_mode, "on_demand_mode must default to true");
        assert!(!remote.frames_head);
        assert!(!remote.on_demand_head_active());
        assert_eq!(remote.feed_max_bytes(), None);

        remote.connect(&ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"fixture","frames_b64":1,"frames_head":1})),
        );
        assert!(remote.frames_b64);
        assert!(remote.frames_head);
        assert!(remote.on_demand_head_active());
        assert_eq!(remote.feed_max_bytes(), Some(160));

        // Toggling off switches to full-frame mode (None).
        remote.on_demand_mode = false;
        assert!(!remote.on_demand_head_active());
        assert_eq!(remote.feed_max_bytes(), None);

        // Toggling back on restores header-only streaming (Some(160)).
        remote.on_demand_mode = true;
        assert!(remote.on_demand_head_active());
        assert_eq!(remote.feed_max_bytes(), Some(160));

        // Agent without frames_head: 1 keeps feed_max_bytes() == None even when on_demand_mode is true.
        let mut legacy = fixture_remote();
        legacy.connect(&ctx);
        finish(
            &mut legacy,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"fixture","frames_head":2})),
        );
        assert!(!legacy.frames_head);
        assert!(!legacy.on_demand_head_active());
        assert_eq!(legacy.feed_max_bytes(), None);
    }

    #[test]
    fn original_download_resolves_the_selected_recordings_sealed_segment() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        let mut recording = session("same", "stopped", 1);
        recording["generation"] = json!("a".repeat(32));
        remote.observe_session(&recording, true);
        remote.request_segments(0, &ctx);
        let pending = remote.pending.take().unwrap();
        let req = pending.rx.try_recv().unwrap().unwrap();
        assert_eq!(req["op"], "segments");
        assert_eq!(req["session_id"], "same");
        assert_eq!(req["generation"], recording["generation"]);
        remote.receive(pending, Ok(json!({"segments":[{"segment":1, "bytes":"321", "format":"pcap"}], "next_after_segment":null, "generation":recording["generation"]})), &ctx);
        assert!(matches!(remote.save_intent, Some(SaveTarget::Segment(s)) if s.bytes==321));
        recording["generation"] = json!("b".repeat(32));
        remote.observe_session(&recording, false);
        assert!(remote.save_intent.is_none());
        assert!(remote.archive.segments.is_empty());
    }

    #[test]
    fn detail_fetcher_fetches_full_packet_and_uses_latest_wins() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("sess-9", "stopped", 10), true);
        assert_eq!(remote.selected_source().unwrap().0.session, "sess-9");

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_gate = Arc::clone(&gate);
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let worker_seen = Arc::clone(&seen);
        remote.detail_fixture = Some(Arc::new(move |req: Value| {
            assert_eq!(req["op"], "packet");
            assert_eq!(req["id"], "detail");
            assert_eq!(req["session_id"], "sess-9");
            let pkt_id = req["packet_id"].as_str().unwrap().to_owned();
            worker_seen.lock().unwrap().push(pkt_id.clone());
            if pkt_id == "1" {
                let (lock, cvar) = &*worker_gate;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cvar.wait(open).unwrap();
                }
            }
            Ok(json!({
                "row": {"packet_id": pkt_id},
                "raw_hex": if pkt_id == "5" { "deadbeefcafe" } else { "0102" },
                "fields": []
            }))
        }));

        // First request blocks on gate while user clicks rapidly 2 -> 3 -> 4 -> 5.
        let source = remote.selected_source().unwrap().0;
        remote.request_full_packet(&source, 1, &ctx);
        let start = Instant::now();
        while seen.lock().unwrap().is_empty() && start.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(5));
        }
        remote.request_full_packet(&source, 2, &ctx);
        remote.request_full_packet(&source, 3, &ctx);
        remote.request_full_packet(&source, 4, &ctx);
        remote.request_full_packet(&source, 5, &ctx);

        // Release packet 1 so worker proceeds directly to packet 5 (latest-wins).
        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

        let mut replies = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while replies.len() < 2 && Instant::now() < deadline {
            if let Some(item) = remote.poll_full_packet() {
                replies.push(item);
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0], (source.clone(), 1, Ok(vec![0x01, 0x02])));
        assert_eq!(
            replies[1],
            (source, 5, Ok(vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe]))
        );
        assert_eq!(*seen.lock().unwrap(), vec!["1".to_owned(), "5".to_owned()]);

        remote.status["started_ns"] = json!("2000000000");
        assert_ne!(remote.selected_source().unwrap().0, replies[0].0);
        let token = "b".repeat(32);
        remote.status["generation"] = json!(token);
        let next_source = remote.selected_source().unwrap().0;
        assert_ne!(next_source, replies[0].0);
        remote.config.port = Some(2222);
        assert_ne!(next_source, remote.selected_source().unwrap().0);
        let next_source = remote.selected_source().unwrap().0;
        remote.detail_fetcher = None;
        remote.detail_fixture = Some(Arc::new(move |req| {
            assert_eq!(req["op"], "packet_at_v2");
            assert_eq!(req["through_id"], "1");
            assert_eq!(req["generation"], token);
            Ok(json!({"generation":"wrong", "raw_hex":"dead"}))
        }));
        remote.request_full_packet(&next_source, 1, &ctx);
        let reply = remote
            .detail_fetcher
            .as_ref()
            .unwrap()
            .results
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert_eq!(reply.0, next_source);
        assert!(reply.2.is_err());

        remote.disconnect();
        assert!(remote.detail_fetcher.is_none());
    }

    #[test]
    fn poll_recovers_when_worker_drops_pending_reply_channel() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.link = Link::Available;
        let (tx, rx) = mpsc::sync_channel(1);
        remote.pending_seq = remote.request_seq;
        remote.pending = Some(Pending {
            op: Op::Start,
            args: json!({"session_id": "s1"}),
            rx,
        });
        assert!(remote.user_busy());
        // Simulate worker thread exiting/panicking without sending a reply.
        drop(tx);
        remote.poll(&ctx);
        assert!(remote.pending.is_none());
        assert!(!remote.user_busy());
        assert!(remote.client.is_none());
        assert_eq!(remote.link, Link::Lost);
        assert!(matches!(remote.error, Some((Op::Start, _))));
    }

    #[test]
    fn switch_profile_now_preserves_save_default_error_notice() {
        let ctx = egui::Context::default();
        let dir = std::env::temp_dir().join(format!(
            "pa-switch-save-err-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let prev = std::env::var_os("PROTOCOL_ANALYZER_REMOTE_CONFIG");
        // Pointing config path at an existing directory forces save_default() to fail.
        std::env::set_var("PROTOCOL_ANALYZER_REMOTE_CONFIG", &dir);

        let mut store = config::RemoteConfigStore::from_single(config::RemoteConfig {
            host: "host-a".into(),
            ..Default::default()
        });
        store.profiles.push(config::RemoteHostProfile {
            id: "profile-b".into(),
            tag: "Host B".into(),
            config: config::RemoteConfig {
                host: "host-b".into(),
                ..Default::default()
            },
        });
        let mut remote = Remote::from_store(store);
        remote.fixture_bridge = fixture_remote().fixture_bridge;
        remote.switch_profile_now("profile-b", &ctx);

        match prev {
            Some(v) => std::env::set_var("PROTOCOL_ANALYZER_REMOTE_CONFIG", v),
            None => std::env::remove_var("PROTOCOL_ANALYZER_REMOTE_CONFIG"),
        }
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(remote.active_profile_id(), "profile-b");
        assert!(
            remote.notice.is_some(),
            "save_default() failure must remain visible in remote.notice after switch"
        );
    }

    #[test]
    fn review_close_escape_sets_take_close_cancelled_once() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("live-close", "running", 12), true);
        assert!(!remote.take_close_cancelled());

        let mut raw = egui::RawInput::default();
        raw.viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .events
            .push(egui::ViewportEvent::Close);
        let _ = ctx.run(raw, |ctx| {
            remote.review_close(ctx);
        });
        assert!(remote.close_check.is_some());
        assert!(!remote.take_close_cancelled());

        // Press Escape to cancel close review.
        let mut cancel_raw = egui::RawInput::default();
        cancel_raw.events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(cancel_raw, |ctx| {
            remote.review_close(ctx);
        });
        assert!(remote.close_check.is_none());
        assert!(remote.take_close_cancelled());
        assert!(!remote.take_close_cancelled());
    }
}

// The native QA build exercises the normal SSH client against an isolated
// loopback namespace. It can never start or restart a remote service.
#[cfg(feature = "qa-resident")]
impl Remote {
    pub(crate) fn lab_fresh(&self) -> bool {
        self.ready()
            && !self.discovery
            && self.sessions.is_empty()
            && !is_active(&self.recording)
            && self.interfaces.len() == 1
            && self.interface == "lo"
            && self.interfaces[0]["name"] == "lo"
            && self.interfaces[0]["supported"] == true
            && self.workbench_query
    }
    pub(crate) fn lab_replay_ready(&self) -> bool {
        self.ready()
            && !self.discovery
            && self.sessions.len() == 1
            && self.sessions[0]["interface"] == "lo"
            && self.sessions[0]["state"] == "stopped"
            && self.sessions[0]["session_id"].as_str().is_some_and(|id|id.starts_with("pa-soak-"))
            && self.workbench_query
    }
    pub(crate) fn lab_disconnect(&mut self) {
        self.disconnect()
    }
    pub(crate) fn lab_loopback_fresh(&self, indexed:bool) -> bool {
        self.ready()
            && !self.discovery
            && self.sessions.is_empty()
            && !is_active(&self.recording)
            && self.interface == "lo"
            && self.interfaces.iter().filter(|x| x["supported"] == true)
                .map(|x| x["name"].as_str()).eq([Some("lo")])
            && self.workbench_query==indexed
    }
    pub(crate) fn lab_copy(&mut self, ctx: &egui::Context, file: &std::path::Path) -> bool {
        if !self.ready() || self.download.is_some() {
            return false;
        }
        if file.is_file() {
            return true;
        }
        if let Some(target) = self.full_save_target() {
            self.start_download(target, file.to_owned(), ctx);
        }
        false
    }
}
