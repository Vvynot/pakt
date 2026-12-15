//! One owned SSH bridge per viewer, using the existing sequential line protocol.
use serde_json::Value;
use std::{
    ffi::{OsStr, OsString},
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

use super::{
    config::{
        powershell_encoded_command, RemoteConfig, RemoteProfile, RemoteTargetOs,
        WINDOWS_AGENT_NOT_READY,
    },
    download::Download,
    valid_host,
};

const BRIDGE: &str = "/usr/local/libexec/protocol-analyzer/protocol-analyzer-agent bridge --state-dir /var/lib/protocol-analyzer/state";
const PREVIEW_BRIDGE: &str = "/usr/local/libexec/protocol-analyzer/preview-v4/protocol-analyzer-agent bridge --state-dir /var/lib/protocol-analyzer/preview-v4/state";
const PREVIEW_SERVICE_START: &str =
    "/usr/local/libexec/protocol-analyzer/preview-v4/preview-demo.py start";
// Fixed command: never interpolates a user-controlled host or interface.
const OFFICIAL_SERVICE_START: &str = r#"[ -x /usr/local/libexec/protocol-analyzer/activate-listener ] || exit 41; /usr/local/libexec/protocol-analyzer/activate-listener; result=$?; [ "$result" -eq 0 ] || exit "$result"; i=0; while [ "$i" -lt 100 ]; do [ -S /var/lib/protocol-analyzer/state/agent.sock ] && exit 0; /bin/sleep 0.1; i=$((i+1)); done; exit 44"#;
const HOST_INTERFACES_COMMAND: &str =
    "ip -j link show 2>/dev/null || /usr/sbin/ip -j link show || /sbin/ip -j link show";
const WINDOWS_HOST_INTERFACES_SCRIPT: &str = concat!(
    "$ErrorActionPreference = 'Stop'; ",
    "Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred,Deprecated | ",
    "Select-Object -First 512 | ForEach-Object { [Console]::WriteLine($_.IPAddress) }"
);
const HOST_INTERFACES_LIMIT: u64 = 256 * 1024;
const HOST_INTERFACES_TIMEOUT: Duration = Duration::from_secs(12);
pub(super) const PREVIEW_FLAG: &str = "--remote-preview-v4";

static CUSTOM_PROFILES: OnceLock<Mutex<Vec<RemoteProfile>>> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Profile {
    Official,
    PreviewV4,
    Custom(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServiceAction {
    Start,
    Restart,
}

impl ServiceAction {
    pub(super) fn verb(self) -> &'static str {
        match self {
            Self::Start => "启动",
            Self::Restart => "重启",
        }
    }
}

fn profile_for_args(args: impl IntoIterator<Item = OsString>) -> Profile {
    if args.into_iter().any(|arg| arg == PREVIEW_FLAG) {
        Profile::PreviewV4
    } else {
        Profile::Official
    }
}

pub(super) fn initial_profile() -> Profile {
    profile_for_args(std::env::args_os().skip(1))
}

impl Profile {
    pub(super) fn custom(config: RemoteConfig) -> Self {
        Self::custom_profile(RemoteProfile {
            config,
            target_os: None,
        })
    }

    pub(super) fn custom_profile(mut profile: RemoteProfile) -> Self {
        profile.config = profile.config.normalized();
        let store = CUSTOM_PROFILES.get_or_init(|| Mutex::new(Vec::new()));
        let mut list = store.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = list.iter().position(|existing| existing == &profile) {
            return Self::Custom(pos as u64);
        }
        let id = list.len() as u64;
        list.push(profile);
        Self::Custom(id)
    }

    pub(super) fn config(self) -> Option<RemoteConfig> {
        self.remote_profile().map(|profile| profile.config)
    }

    fn remote_profile(self) -> Option<RemoteProfile> {
        let Self::Custom(id) = self else {
            return None;
        };
        let store = CUSTOM_PROFILES.get()?;
        let list = store.lock().unwrap_or_else(|e| e.into_inner());
        list.get(id as usize).cloned()
    }

    pub(super) fn targets_windows(self) -> bool {
        self.remote_profile()
            .is_some_and(|profile| profile.effective_target_os() == RemoteTargetOs::Windows)
    }

    pub(super) fn is_preview(self) -> bool {
        matches!(self, Self::PreviewV4)
    }

    pub(super) fn is_standard(self) -> bool {
        !self.is_preview()
    }

    pub(super) fn has_service_start(self) -> bool {
        match self {
            Self::Official | Self::PreviewV4 => true,
            Self::Custom(_) => self.remote_profile().is_some_and(|profile| {
                match profile.target_os {
                    Some(os) => profile.config.service_command(os, false),
                    None => profile.config.service_start_command_resolved(),
                }
                .is_ok()
            }),
        }
    }

    fn bridge_command(self) -> Result<String, Error> {
        match self {
            Self::Official => Ok(BRIDGE.to_owned()),
            Self::PreviewV4 => Ok(PREVIEW_BRIDGE.to_owned()),
            Self::Custom(_) => {
                let profile = self
                    .remote_profile()
                    .ok_or_else(|| Error::InvalidRequest("远端配置不可用".into()))?;
                match profile.target_os {
                    Some(os) => profile.config.bridge_command_for(os),
                    None => profile.config.bridge_command(),
                }
                .map_err(Error::InvalidRequest)
            }
        }
    }

    fn permits_host(self, host: &str) -> bool {
        valid_host(host) && (!self.is_preview() || host == "remote-host")
    }

    pub(super) fn service_start(self, host: &str) -> Result<String, Error> {
        if !valid_host(host) {
            return Err(Error::InvalidRequest("SSH 主机格式无效".into()));
        }
        match self {
            Self::PreviewV4 if host == "remote-host" => Ok(PREVIEW_SERVICE_START.to_owned()),
            Self::PreviewV4 => Err(Error::InvalidRequest(
                "远端 v4 预览仅支持 remote-host 主机别名".into(),
            )),
            Self::Official => Ok(OFFICIAL_SERVICE_START.to_owned()),
            Self::Custom(_) => self.custom_service(false),
        }
    }

    pub(super) fn service_restart(self, host: &str) -> Result<String, Error> {
        if !valid_host(host) {
            return Err(Error::InvalidRequest("SSH 主机格式无效".into()));
        }
        self.custom_service(true)
    }

    fn custom_service(self, restart: bool) -> Result<String, Error> {
        let profile = self
            .remote_profile()
            .ok_or_else(|| Error::InvalidRequest("当前远端配置不支持此服务操作".into()))?;
        match (profile.target_os, restart) {
            (Some(os), _) => profile.config.service_command(os, restart),
            (None, true) => profile.config.service_restart_command_resolved(),
            (None, false) => profile.config.service_start_command_resolved(),
        }
        .map_err(Error::InvalidRequest)
    }
}
const MAX_REPLY: u64 = 4 * 1024 * 1024 + 64 * 1024;

const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(18);
const COLD_START_TIMEOUT: Duration = Duration::from_secs(30);
const COLD_RETRY_DELAY: Duration = Duration::from_millis(250);
const CANCEL_CHECK: Duration = Duration::from_millis(25);
const MAX_REQUEST: usize = 8192;
const MAX_DIAGNOSTICS: usize = 4096;
const SERVICE_START_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) type Reply = Result<Value, Error>;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Remote { code: String, message: String },
    Transport(String),
    ServiceUnavailable,
    InvalidRequest(String),
    LocalIo(String),
    Cancelled,
}

impl Error {
    fn transport(error: impl fmt::Display) -> Self {
        Self::Transport(error.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote { code, message } => write!(f, "远端：{code}: {message}"),
            Self::ServiceUnavailable => {
                f.write_str("远端代理所需文件或服务套接字不存在；服务可能未启动。")
            }
            Self::Transport(message) | Self::InvalidRequest(message) | Self::LocalIo(message) => {
                f.write_str(message)
            }
            Self::Cancelled => f.write_str("远端查看已中断"),
        }
    }
}

#[derive(Clone)]
struct Frame {
    id: String,
    bytes: Vec<u8>,
    idempotent_hello: bool,
}

impl Frame {
    fn new(request: Value) -> Result<Self, Error> {
        let id = request["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            .ok_or_else(|| Error::InvalidRequest("请求 ID 无效".into()))?
            .to_owned();
        let idempotent_hello = request.get("op").and_then(Value::as_str) == Some("hello");
        let mut bytes =
            serde_json::to_vec(&request).map_err(|e| Error::InvalidRequest(e.to_string()))?;
        if bytes.len() >= MAX_REQUEST {
            return Err(Error::InvalidRequest("请求过大".into()));
        }
        bytes.push(b'\n');
        Ok(Self {
            id,
            bytes,
            idempotent_hello,
        })
    }
}

pub(super) struct Client {
    jobs: mpsc::SyncSender<Job>,
    cancelled: Arc<AtomicBool>,
}

enum Work {
    Rpc(Frame),
    Download(Download),
    Service(ServiceAction),
    HostInterfaces,
}

impl Work {
    fn run(self, peer: &BridgeProcess, timeout: Duration, cancelled: &AtomicBool) -> Reply {
        match self {
            Self::Rpc(frame) => peer.query(frame, timeout, cancelled),
            Self::Download(download) => download.save(
                |request| peer.query(Frame::new(request)?, timeout, cancelled),
                cancelled,
            ),
            Self::Service(_) | Self::HostInterfaces => {
                unreachable!("fixed commands use their own SSH process")
            }
        }
    }
}

struct Job {
    work: Work,
    reply: mpsc::SyncSender<Reply>,
    completed: Box<dyn FnOnce() + Send>,
}

impl Client {
    pub(super) fn new(host: String, profile: Profile) -> Result<Self, Error> {
        Self::with_profile(host, "ssh".into(), IDLE_TIMEOUT, REQUEST_TIMEOUT, profile)
    }

    #[allow(dead_code)]
    pub(super) fn with_config(config: RemoteConfig) -> Result<Self, Error> {
        let cfg = config.normalized();
        cfg.validate().map_err(Error::InvalidRequest)?;
        let host = cfg.host.clone();
        let profile = Profile::custom(cfg);
        Self::new(host, profile)
    }

    #[allow(dead_code)]
    pub(super) fn with_program(
        host: String,
        program: OsString,
        idle: Duration,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::with_profile(host, program, idle, timeout, Profile::Official)
    }

    fn with_profile(
        host: String,
        program: OsString,
        idle: Duration,
        timeout: Duration,
        profile: Profile,
    ) -> Result<Self, Error> {
        if !profile.permits_host(&host) {
            return Err(Error::InvalidRequest(if profile == Profile::PreviewV4 {
                "远端 v4 预览仅支持 remote-host 主机别名".into()
            } else {
                "SSH 主机别名格式无效".into()
            }));
        }
        let (jobs, pending) = mpsc::sync_channel::<Job>(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancelled);
        thread::Builder::new()
            .name("remote-ssh".into())
            .spawn(move || {
                run(
                    &host,
                    &program,
                    profile,
                    idle,
                    timeout,
                    pending,
                    worker_cancel,
                )
            })
            .map_err(|err| Error::transport(format!("启动远端请求线程失败：{err}")))?;
        Ok(Self { jobs, cancelled })
    }

    pub(super) fn submit(
        &self,
        request: Value,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::Rpc(Frame::new(request)?), reply, completed)
    }

    pub(super) fn submit_download(
        &self,
        download: Download,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::Download(download), reply, completed)
    }

    pub(super) fn submit_service(
        &self,
        action: ServiceAction,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::Service(action), reply, completed)
    }

    pub(super) fn submit_host_interfaces(
        &self,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::HostInterfaces, reply, completed)
    }

    fn submit_work(
        &self,
        work: Work,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.jobs
            .try_send(Job {
                work,
                reply,
                completed: Box::new(completed),
            })
            .map_err(|_| Error::transport("远端请求线程不可用"))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

fn run(
    host: &str,
    program: &OsStr,
    profile: Profile,
    idle: Duration,
    timeout: Duration,
    pending: mpsc::Receiver<Job>,
    cancelled: Arc<AtomicBool>,
) {
    let mut bridge = None::<BridgeProcess>;
    loop {
        let job = if bridge.is_some() {
            match pending.recv_timeout(idle) {
                Ok(job) => job,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    bridge = None;
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            let Ok(job) = pending.recv() else { break };
            job
        };
        // An already exited child can be replaced before dispatch. After writing,
        // even an interrupted mutation might have taken effect on the remote host.
        if bridge
            .as_mut()
            .is_some_and(|peer| peer.child.try_wait().ok().flatten().is_some())
        {
            bridge = None;
        }
        let mut already_finalized = false;
        let response = if cancelled.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else if let Work::Service(action) = job.work {
            bridge = None;
            run_service(host, program, profile, action, &cancelled)
        } else if matches!(job.work, Work::HostInterfaces) {
            host_interfaces(host, program, profile, &cancelled)
        } else if let Some(peer) = &bridge {
            job.work.run(peer, timeout, &cancelled)
        } else {
            let effective_timeout = if timeout == REQUEST_TIMEOUT {
                COLD_START_TIMEOUT
            } else {
                timeout
            };
            match job.work {
                Work::Rpc(frame) if frame.idempotent_hello => {
                    let first = match BridgeProcess::start(host, program, profile) {
                        Ok(peer) => {
                            let result =
                                peer.query(frame.clone(), effective_timeout, &cancelled);
                            bridge = Some(peer);
                            result
                        }
                        Err(error) => Err(error),
                    };
                    match first {
                        Err(Error::Transport(error)) => {
                            let diagnostic = bridge
                                .take()
                                .and_then(|mut peer| peer.stop(should_wait_for_exit(&error)));
                            let classified = classify_transport_error_for_target(
                                &error,
                                diagnostic.as_deref(),
                                profile.targets_windows(),
                            );
                            if classified.is_none()
                                && is_transient_cold_connect_error(&error, diagnostic.as_deref())
                            {
                                if !wait_cancel_aware(COLD_RETRY_DELAY, &cancelled) {
                                    Err(Error::Cancelled)
                                } else {
                                    match BridgeProcess::start(host, program, profile) {
                                        Ok(peer) => {
                                            let result =
                                                peer.query(frame, effective_timeout, &cancelled);
                                            bridge = Some(peer);
                                            result
                                        }
                                        Err(error) => Err(error),
                                    }
                                }
                            } else {
                                already_finalized = true;
                                match classified {
                                    Some(classified) => Err(classified),
                                    None => Err(Error::Transport(describe_transport_error(
                                        &error,
                                        diagnostic.as_deref(),
                                    ))),
                                }
                            }
                        }
                        other => other,
                    }
                }
                work => match BridgeProcess::start(host, program, profile) {
                    Ok(peer) => {
                        let result = work.run(&peer, effective_timeout, &cancelled);
                        bridge = Some(peer);
                        result
                    }
                    Err(error) => Err(error),
                },
            }
        };
        let response = if already_finalized {
            response
        } else {
            match response {
                Err(Error::Transport(error)) => {
                    let diagnostic = bridge
                        .take()
                        .and_then(|mut peer| peer.stop(should_wait_for_exit(&error)));
                    match classify_transport_error_for_target(
                        &error,
                        diagnostic.as_deref(),
                        profile.targets_windows(),
                    ) {
                        Some(error) => Err(error),
                        None => Err(Error::Transport(describe_transport_error(
                            &error,
                            diagnostic.as_deref(),
                        ))),
                    }
                }
                Err(Error::Cancelled) => {
                    bridge = None;
                    Err(Error::Cancelled)
                }
                reply => reply,
            }
        };
        if job.reply.try_send(response).is_err() {
            break;
        }
        (job.completed)();
    }
}

fn is_closed_or_broken_error(error: &str) -> bool {
    error == "远端连接已关闭，未收到响应"
        || error == "SSH 响应通道已关闭"
        || error == "SSH 请求通道已关闭"
        || error.contains("Broken pipe")
}

fn should_wait_for_exit(error: &str) -> bool {
    is_closed_or_broken_error(error) || error == "远端响应不完整"
}

fn wait_cancel_aware(delay: Duration, cancelled: &AtomicBool) -> bool {
    let start = Instant::now();
    loop {
        if cancelled.load(Ordering::Acquire) {
            return false;
        }
        let remaining = delay.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return true;
        }
        thread::sleep(remaining.min(CANCEL_CHECK));
    }
}

fn is_transient_cold_connect_error(error: &str, diagnostic: Option<&str>) -> bool {
    let err_lower = error.to_ascii_lowercase();
    let diag_trimmed = diagnostic.map(str::trim).unwrap_or("");
    let diag_lower = diag_trimmed.to_ascii_lowercase();
    let windows_not_ready_lower = WINDOWS_AGENT_NOT_READY.to_ascii_lowercase();

    let permanent_markers = [
        "permission denied",
        "authentication failed",
        "too many authentication failures",
        "host key verification failed",
        "remote host identification has changed",
        "could not resolve hostname",
        "name or service not known",
        "nodename nor servname",
        "command not found",
        "not found or not executable",
        "itemnotfoundexception",
        "commandnotfoundexception",
        "not recognized as the name",
        "is not recognized",
        "invalid agent",
        "mode 0700",
        "state directory must be",
        "cap_net_raw",
        "operation not permitted",
        "too large",
        "bad configuration option",
        "no such identity",
        "no matching ",
        windows_not_ready_lower.as_str(),
    ];
    if error.contains("超过大小限制")
        || diag_trimmed.contains("超过大小限制")
        || diag_trimmed.contains("无法将")
        || permanent_markers
            .iter()
            .any(|marker| err_lower.contains(marker) || diag_lower.contains(marker))
    {
        return false;
    }
    if diag_lower.lines().map(str::trim).any(|line| {
        line.contains("no such file or directory")
            || line.ends_with(": not found")
            || (line.contains("agent.sock")
                && (line.contains("connection refused")
                    || line.contains("no such file or directory")))
            || (line.starts_with("protocol-analyzer-agent")
                && (line.contains("not found")
                    || line.contains("no such file or directory")
                    || line.contains("connection refused")
                    || line.contains("(os error 2)")
                    || line.contains("(os error 3)")
                    || line.contains("(os error 10061)")))
    }) {
        return false;
    }
    error.contains("超时")
        || err_lower.contains("timed out")
        || diag_lower.contains("timed out")
        || diag_lower.contains("timeout")
        || error.contains("已关闭")
        || err_lower.contains("broken pipe")
        || err_lower.contains("connection reset")
        || diag_lower.contains("broken pipe")
        || diag_lower.contains("connection reset")
        || diag_lower.contains("connection refused")
        || diag_lower.contains("connection closed")
        || diag_lower.contains("kex_exchange_identification")
        || diag_lower.contains("banner exchange")
        || diag_lower.contains("unexpected eof")
}

#[cfg(test)]
fn classify_transport_error(error: &str, diagnostic: Option<&str>) -> Option<Error> {
    classify_transport_error_for_target(error, diagnostic, false)
}

fn classify_transport_error_for_target(
    error: &str,
    diagnostic: Option<&str>,
    windows: bool,
) -> Option<Error> {
    let closed_or_broken = is_closed_or_broken_error(error);
    if !closed_or_broken {
        return None;
    }
    let d = diagnostic?;
    if windows
        && d.lines().any(|line| {
            let line = line.trim();
            line == WINDOWS_AGENT_NOT_READY
                || (line.starts_with("protocol-analyzer-agent:")
                    && [" (os error 2)", " (os error 3)", " (os error 10061)"]
                        .iter()
                        .any(|suffix| line.ends_with(suffix)))
        })
    {
        return Some(Error::ServiceUnavailable);
    }
    // Distinguish agent runtime socket failures from shell "command not found"
    // or ssh daemon connection failures, tolerating preceding SSH warnings.
    let agent_missing_sock = d.lines().map(str::trim).any(|line| {
        line == "protocol-analyzer-agent: No such file or directory (os error 2)"
            || (line.contains("agent.sock")
                && (line.contains("No such file or directory")
                    || line.contains("Connection refused")))
            || (line.starts_with("protocol-analyzer-agent") && line.contains("Connection refused"))
    });
    if agent_missing_sock {
        Some(Error::ServiceUnavailable)
    } else {
        None
    }
}

fn describe_transport_error(error: &str, diagnostic: Option<&str>) -> String {
    match diagnostic {
        Some(d)
            if d.contains("Permission denied (publickey")
                || d.contains("Permission denied (password")
                || d.contains("Permission denied (keyboard-interactive")
                || d.lines()
                    .any(|line| line.contains("Permission denied") && line.contains("ssh")) =>
        {
            format!("SSH 认证失败，请检查密钥、用户名或 ~/.ssh/config 配置：{d}")
        }
        Some(d)
            if d.contains("mode 0700")
                || d.contains("state directory must be")
                || d.contains("invalid agent socket ownership or mode") =>
        {
            format!("远端状态目录权限或属主不符合要求（需为当前账号所有且权限 0700）：{d}")
        }
        Some(d)
            if d.contains("CAP_NET_RAW")
                || d.contains("cap_net_raw")
                || d.lines().any(|line| {
                    line.contains("AF_PACKET")
                        && (line.contains("Operation not permitted")
                            || line.contains("Permission denied"))
                }) =>
        {
            format!(
                "远端服务没有网卡采集权限。请管理员检查 CAP_NET_RAW。{d}"
            )
        }
        Some(d) if d.contains("Permission denied") => {
            format!("远端权限不足，请检查当前账号对状态目录或采集套接字的访问权限：{d}")
        }
        Some(d) if d.contains("Host key verification failed") => {
            format!("SSH 主机密钥校验失败，请确认主机指纹或在“远端采集”设置中调整校验模式：{d}")
        }
        Some(d)
            if d.contains("Could not resolve hostname")
                || d.contains("Name or service not known")
                || d.contains("nodename nor servname") =>
        {
            format!("无法解析远端主机名，请检查主机地址或 ~/.ssh/config：{d}")
        }
        Some(d) if d.contains("Connection refused") => {
            format!("远端连接被拒绝，请检查主机地址、SSH 端口或远端采集服务状态：{d}")
        }
        Some(d)
            if d.contains("not found or not executable")
                || d.contains("command not found")
                || d.contains("ItemNotFoundException")
                || d.contains("CommandNotFoundException")
                || d.contains("is not recognized")
                || d.contains("无法将")
                || d.lines().map(str::trim).any(|line| {
                    line.contains("protocol-analyzer-agent")
                        && (line.ends_with("not found")
                            || (line.ends_with("No such file or directory")
                                && !line.contains("(os error")))
                }) =>
        {
            format!(
                "远端采集代理无法启动（未找到或缺少执行权限），请在“远端采集”设置中核对采集代理路径：{d}"
            )
        }
        Some(d) if d.contains("agent.sock") => {
            format!("远端采集服务尚未运行或状态目录不匹配，请检查采集代理服务与状态目录：{d}")
        }
        Some(d) if !d.is_empty() => format!("{error}: {d}"),
        _ => error.to_owned(),
    }
}

struct IoChannels {
    requests: mpsc::SyncSender<Frame>,
    replies: mpsc::Receiver<Reply>,
    diagnostics: mpsc::Receiver<String>,
}

struct BridgeProcess {
    child: Child,
    io: IoChannels,
}

fn ssh_command(program: &OsStr, host: &str, profile: Profile, command: &str) -> Command {
    let mut ssh = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        ssh.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let (strict_host_key, port, identity) = match profile.config() {
        Some(cfg) => (
            cfg.strict_host_key,
            cfg.port,
            (!cfg.ssh_identity.trim().is_empty()).then_some(cfg.ssh_identity),
        ),
        None => (true, None, None),
    };
    let host_key_opt = if strict_host_key {
        "StrictHostKeyChecking=yes"
    } else {
        "StrictHostKeyChecking=accept-new"
    };
    ssh.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        host_key_opt,
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=10",
        "-o",
        "ServerAliveCountMax=3",
    ]);
    if let Some(port) = port {
        ssh.args(["-p", &port.to_string()]);
    }
    if let Some(identity) = identity {
        ssh.arg("-i").arg(identity);
    }
    ssh.arg(host).arg(command);
    ssh
}

fn run_service(
    host: &str,
    program: &OsStr,
    profile: Profile,
    action: ServiceAction,
    cancelled: &AtomicBool,
) -> Reply {
    let command = match action {
        ServiceAction::Start => profile.service_start(host)?,
        ServiceAction::Restart => profile.service_restart(host)?,
    };
    let verb = action.verb();
    let mut child = ssh_command(program, host, profile, &command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::transport(format!("启动 SSH: {e}")))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| Error::transport("SSH stderr 不可用"))?;
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = thread::Builder::new()
        .name("remote-service-stderr".into())
        .spawn(move || {
            let mut saved = Vec::new();
            let mut block = [0; 1024];
            loop {
                match stderr.read(&mut block) {
                    Ok(0) => break,
                    Ok(n) => saved.extend_from_slice(
                        &block[..n.min(MAX_DIAGNOSTICS.saturating_sub(saved.len()))],
                    ),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&saved).trim().to_owned());
        });
    if let Err(error) = reader {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::transport(format!("启动 SSH 日志线程失败：{error}")));
    }
    let start = Instant::now();
    loop {
        if cancelled.load(Ordering::Acquire) || start.elapsed() >= SERVICE_START_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Transport(format!(
                "{verb}结果未确认；请重新连接检查服务状态"
            )));
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(serde_json::json!({})),
            Ok(Some(status)) => {
                let diagnostic = rx.recv_timeout(Duration::from_millis(150)).ok();
                if profile == Profile::Official {
                    let (code, message) = match status.code() {
                        Some(41) => ("unit_missing", "正式监听服务或启动助手尚未由管理员部署"),
                        Some(42) => ("start_permission", "当前账号无权启动正式监听服务"),
                        Some(44) => ("socket_not_ready", "服务启动后套接字未就绪，请核对状态"),
                        _ => ("start_failed", "正式监听服务启动失败，请核对服务状态"),
                    };
                    return Err(Error::Remote {
                        code: code.into(),
                        message: message.into(),
                    });
                }
                let diag = diagnostic.as_deref().filter(|s| !s.is_empty());
                if matches!(profile, Profile::Custom(_)) {
                    let base = format!("远端采集服务{verb}失败");
                    let message = match (status.code(), diag) {
                        (Some(127), None) => {
                            format!("{base}：未找到远端采集代理或缺少执行权限，请在“远端采集”设置中核对采集代理路径")
                        }
                        (Some(44), None) if profile.targets_windows() => {
                            format!("{base}：采集代理已退出或 agent.endpoint 未就绪")
                        }
                        (Some(44), None) => format!("{base}：进程退出或套接字未就绪"),
                        _ => {
                            let described = describe_transport_error(&base, diag);
                            if described.starts_with(&base) {
                                described
                            } else {
                                format!("{base}：{described}")
                            }
                        }
                    };
                    return Err(Error::Transport(message));
                }
                return Err(Error::Transport(describe_transport_error(
                    "隔离服务启动未确认，请检查远端状态",
                    diag,
                )));
            }
            Ok(None) => thread::sleep(CANCEL_CHECK),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Transport(format!("{verb}结果未确认：{error}")));
            }
        }
    }
}

/// A fixed read-only SSH query. It is independent of the agent and cannot
/// start either a service or a capture.
fn host_interfaces(host: &str, program: &OsStr, profile: Profile, cancelled: &AtomicBool) -> Reply {
    if profile.is_preview() || !valid_host(host) {
        return Err(Error::InvalidRequest(
            "当前主机或配置不支持只读网卡查询".into(),
        ));
    }
    let windows = profile.targets_windows();
    let command = if windows {
        powershell_encoded_command(WINDOWS_HOST_INTERFACES_SCRIPT).map_err(Error::InvalidRequest)?
    } else {
        HOST_INTERFACES_COMMAND.to_owned()
    };
    let mut child = ssh_command(program, host, profile, &command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::transport(format!("启动 SSH: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::transport("SSH stdout 不可用"))?;
    let (tx, rx) = mpsc::sync_channel(1);
    if let Err(error) = thread::Builder::new()
        .name("remote-interface-output".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(HOST_INTERFACES_LIMIT + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = tx.try_send(result);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::transport(format!("启动网卡查询线程失败：{error}")));
    }
    let start = Instant::now();
    loop {
        if cancelled.load(Ordering::Acquire) || start.elapsed() >= HOST_INTERFACES_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return if cancelled.load(Ordering::Acquire) {
                Err(Error::Cancelled)
            } else {
                Err(Error::transport("远端网卡查询超时"))
            };
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let data = rx
                    .recv_timeout(Duration::from_millis(200))
                    .map_err(|_| Error::transport("远端网卡响应不完整"))?
                    .map_err(|_| Error::transport("读取远端网卡响应失败"))?;
                return if windows {
                    parse_windows_host_interfaces(&data)
                } else {
                    parse_host_interfaces(&data)
                };
            }
            Ok(Some(_)) => {
                return Err(Error::transport(if windows {
                    "无法读取远端宿主网卡，请检查 SSH 或 Get-NetIPAddress"
                } else {
                    "无法读取远端宿主网卡，请检查 SSH 或 ip 命令"
                }))
            }
            Ok(None) => thread::sleep(CANCEL_CHECK),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::transport("远端网卡查询失败"));
            }
        }
    }
}

fn parse_windows_host_interfaces(data: &[u8]) -> Reply {
    use std::{collections::BTreeSet, net::Ipv4Addr};

    if data.len() as u64 > HOST_INTERFACES_LIMIT {
        return Err(Error::transport("远端网卡响应超过大小限制"));
    }
    let text =
        std::str::from_utf8(data).map_err(|_| Error::transport("远端 IPv4 网卡响应格式无效"))?;
    let mut addresses = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        if index >= 512 {
            return Err(Error::transport("远端 IPv4 网卡数量超过限制"));
        }
        let ip: Ipv4Addr = line
            .trim()
            .parse()
            .map_err(|_| Error::transport("远端 IPv4 网卡地址无效"))?;
        if !ip.is_unspecified() {
            addresses.insert((ip.is_loopback(), ip));
        }
    }
    let interfaces: Vec<_> = addresses
        .into_iter()
        .map(|(_, ip)| {
            serde_json::json!({
                "name": format!("raw:{ip}"), "state": "up", "supported": true,
                "hardware_type": protocol_analyzer_core::windows::windows_parse::LINKTYPE_RAW
            })
        })
        .collect();
    Ok(serde_json::json!({"interfaces":interfaces,"capture_permission":"unknown"}))
}

fn parse_host_interfaces(data: &[u8]) -> Reply {
    if data.len() as u64 > HOST_INTERFACES_LIMIT {
        return Err(Error::transport("远端网卡响应超过大小限制"));
    }
    let value: Value =
        serde_json::from_slice(data).map_err(|_| Error::transport("远端网卡响应格式无效"))?;
    let items = value
        .as_array()
        .filter(|items| items.len() <= 512)
        .ok_or_else(|| Error::transport("远端网卡响应格式无效或网卡过多"))?;
    let mut seen = std::collections::HashSet::new();
    let mut interfaces = Vec::with_capacity(items.len());
    for item in items {
        let name = item["ifname"]
            .as_str()
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 15
                    && !matches!(*name, "." | "..")
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            .ok_or_else(|| Error::transport("远端网卡名称无效"))?;
        if !seen.insert(name) {
            return Err(Error::transport("远端网卡名称重复"));
        }
        let state = item["operstate"]
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 32
                    && s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
            })
            .ok_or_else(|| Error::transport("远端网卡状态无效"))?
            .to_ascii_lowercase();
        let hardware_type = match item["link_type"].as_str() {
            Some("ether") => Some(1u32),
            Some("loopback") => Some(772u32),
            _ => None,
        };
        interfaces.push(
            serde_json::json!({"name":name,"supported":hardware_type.is_some(),
            "hardware_type":hardware_type,"state":state}),
        );
    }
    interfaces.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(serde_json::json!({"interfaces":interfaces,"capture_permission":"unknown"}))
}

impl BridgeProcess {
    fn start(host: &str, program: &OsStr, profile: Profile) -> Result<Self, Error> {
        let bridge_cmd = profile.bridge_command()?;
        let mut child = ssh_command(program, host, profile, &bridge_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::transport(format!("启动 SSH: {e}")))?;

        match set_up_io(&mut child) {
            Ok(io) => Ok(Self { child, io }),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    fn query(&self, frame: Frame, timeout: Duration, cancelled: &AtomicBool) -> Reply {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        self.io
            .requests
            .try_send(frame)
            .map_err(|_| Error::transport("SSH 请求通道已关闭"))?;
        let start = Instant::now();
        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(Error::transport("SSH 超时；请检查主机身份、认证与远端服务"));
            }
            match self.io.replies.recv_timeout(remaining.min(CANCEL_CHECK)) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::transport("SSH 响应通道已关闭"))
                }
            }
        }
    }

    fn stop(&mut self, wait_for_exit: bool) -> Option<String> {
        if wait_for_exit {
            for _ in 0..25 {
                match self.child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => thread::sleep(Duration::from_millis(10)),
                }
            }
        }
        self.reap();
        self.io
            .diagnostics
            .recv_timeout(Duration::from_millis(150))
            .ok()
            .filter(|s| !s.is_empty())
    }

    fn reap(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Drop for BridgeProcess {
    fn drop(&mut self) {
        self.reap();
    }
}

fn set_up_io(child: &mut Child) -> Result<IoChannels, Error> {
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| Error::transport("SSH stdin 不可用"))?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| Error::transport("SSH stdout 不可用"))?;
    let mut error = child
        .stderr
        .take()
        .ok_or_else(|| Error::transport("SSH stderr 不可用"))?;
    let (requests, pending) = mpsc::sync_channel(1);
    let (send, replies) = mpsc::sync_channel(1);
    let (diagnostic, diagnostics) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("remote-ssh-stderr".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let mut block = [0; 1024];
            loop {
                match error.read(&mut block) {
                    Ok(0) => break,
                    Ok(n) => bytes.extend_from_slice(
                        &block[..n.min(MAX_DIAGNOSTICS.saturating_sub(bytes.len()))],
                    ),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = diagnostic.send(String::from_utf8_lossy(&bytes).trim().to_owned());
        })
        .map_err(|e| Error::transport(format!("启动 SSH 日志线程失败：{e}")))?;
    thread::Builder::new()
        .name("remote-ssh-stdio".into())
        .spawn(move || {
            let mut output = BufReader::new(output);
            while let Ok(frame) = pending.recv() {
                let response = exchange(&mut input, &mut output, frame);
                let failed = matches!(response, Err(Error::Transport(_)));
                if send.send(response).is_err() || failed {
                    break;
                }
            }
        })
        .map_err(|e| Error::transport(format!("启动 SSH 输入输出线程失败：{e}")))?;
    Ok(IoChannels {
        requests,
        replies,
        diagnostics,
    })
}

fn exchange(stdin: &mut impl Write, stdout: &mut impl BufRead, frame: Frame) -> Reply {
    let map_io = |err: io::Error| {
        if err.kind() == io::ErrorKind::BrokenPipe {
            Error::transport("远端连接已关闭，未收到响应")
        } else {
            Error::transport(err)
        }
    };
    stdin
        .write_all(&frame.bytes)
        .and_then(|_| stdin.flush())
        .map_err(map_io)?;
    let mut bytes = Vec::new();
    stdout
        .take(MAX_REPLY + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(map_io)?;
    if bytes.len() as u64 > MAX_REPLY {
        return Err(Error::transport("远端响应超过大小限制"));
    }
    if bytes.is_empty() {
        return Err(Error::transport("远端连接已关闭，未收到响应"));
    }
    if !bytes.ends_with(b"\n") {
        return Err(Error::transport("远端响应不完整"));
    }
    let mut value: Value =
        serde_json::from_slice(&bytes).map_err(|e| Error::transport(format!("无效响应: {e}")))?;
    if value["v"] != 1 || value["id"] != frame.id {
        return Err(Error::transport("协议版本或请求 ID 不匹配"));
    }
    match value["ok"].as_bool() {
        Some(true) if value.get("result").is_some() => Ok(value
            .get_mut("result")
            .map(Value::take)
            .unwrap_or(Value::Null)),
        Some(false) => Err(Error::Remote {
            code: value["error"]["code"]
                .as_str()
                .unwrap_or("error")
                .to_owned(),
            message: value["error"]["message"]
                .as_str()
                .unwrap_or("远端错误")
                .to_owned(),
        }),
        _ => Err(Error::transport("响应缺少有效的操作状态")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::is_windows_remote_path;
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn wire_bounds_and_envelope_guards_fail_closed() {
        let prefix = serde_json::to_vec(&json!({"id":"1","value":""}))
            .unwrap()
            .len();
        let largest =
            Frame::new(json!({"id":"1","value":"A".repeat(MAX_REQUEST - prefix - 1)})).unwrap();
        assert_eq!(largest.bytes.len(), MAX_REQUEST);
        assert!(matches!(
            Frame::new(json!({"id":"1","value":"A".repeat(MAX_REQUEST - prefix)})),
            Err(Error::InvalidRequest(_))
        ));
        assert!(matches!(
            Frame::new(json!({"id":"x;"})),
            Err(Error::InvalidRequest(_))
        ));
        let request = || Frame::new(json!({"id":"1","v":1,"op":"status"})).unwrap();
        let mut written = Vec::new();
        let oversized = vec![b'X'; MAX_REPLY as usize + 1];
        let malformed = [
            oversized.as_slice(),
            b"{\"id\":\"2\",\"v\":1,\"ok\":true,\"result\":{}}\n",
            b"{\"id\":\"1\",\"v\":2,\"ok\":true,\"result\":{}}\n",
            b"{\"id\":\"1\",\"v\":1,\"ok\":true,\"result\":{}}",
            b"{\"id\":\"1\",\"v\":1,\"ok\":true}\n",
        ];
        for response in malformed {
            assert!(matches!(
                exchange(&mut written, &mut Cursor::new(response), request()),
                Err(Error::Transport(_))
            ));
        }
        let mut stream = BufReader::new(Cursor::new(
            b"{\"id\":\"1\",\"v\":1,\"ok\":false,\"error\":{\"code\":\"not_found\",\"message\":\"missing\"}}\n{\"id\":\"1\",\"v\":1,\"ok\":true,\"result\":{\"bytes_hex\":\"0102ff\"}}\n"
        ));
        assert_eq!(
            exchange(&mut written, &mut stream, request()),
            Err(Error::Remote {
                code: "not_found".into(),
                message: "missing".into()
            })
        );
        assert_eq!(
            exchange(&mut written, &mut stream, request()).unwrap()["bytes_hex"],
            "0102ff"
        );
    }

    #[test]
    fn eof_truncation_and_oversize_are_distinct() {
        let request = || Frame::new(json!({"id":"1","v":1,"op":"hello"})).unwrap();
        let mut written = Vec::new();
        for (bytes, expected) in [
            (Vec::new(), "远端连接已关闭，未收到响应"),
            (b"{\"v\":1".to_vec(), "远端响应不完整"),
            (vec![b'x'; MAX_REPLY as usize + 1], "远端响应超过大小限制"),
        ] {
            assert_eq!(
                exchange(&mut written, &mut Cursor::new(bytes), request()),
                Err(Error::Transport(expected.into()))
            );
        }
    }

    #[test]
    fn agent_missing_path_is_not_confused_with_missing_executable_or_ssh_failure() {
        let eof = "远端连接已关闭，未收到响应";
        let agent = "protocol-analyzer-agent: No such file or directory (os error 2)";
        assert_eq!(
            classify_transport_error(eof, Some(agent)),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(
            classify_transport_error("远端响应超过大小限制", Some(agent)),
            None
        );
        assert_eq!(
            describe_transport_error("远端响应超过大小限制", Some(agent)),
            format!("远端响应超过大小限制: {agent}")
        );
        let shell = "sh: /usr/local/libexec/protocol-analyzer/protocol-analyzer-agent: No such file or directory";
        assert_eq!(classify_transport_error(eof, Some(shell)), None);
        assert!(describe_transport_error(eof, Some(shell)).contains("远端采集代理无法启动"));
        let ssh = "Permission denied (publickey).";
        assert_eq!(classify_transport_error(eof, Some(ssh)), None);
        assert!(describe_transport_error(eof, Some(ssh)).contains("SSH 认证失败"));
        let sock_missing =
            "failed to connect /run/protocol-analyzer/agent.sock: No such file or directory";
        assert_eq!(
            classify_transport_error(eof, Some(sock_missing)),
            Some(Error::ServiceUnavailable)
        );
        let sock_refused = "protocol-analyzer-agent: Connection refused (os error 111)";
        assert_eq!(
            classify_transport_error(eof, Some(sock_refused)),
            Some(Error::ServiceUnavailable)
        );
        let ssh_refused = "ssh: connect to host example port 22: Connection refused";
        assert_eq!(classify_transport_error(eof, Some(ssh_refused)), None);
        assert!(describe_transport_error(eof, Some(ssh_refused)).contains("连接被拒绝"));
        let generic_missing = "bash: line 1: protocol-analyzer-agent: command not found";
        assert_eq!(classify_transport_error(eof, Some(generic_missing)), None);
        assert!(
            describe_transport_error(eof, Some(generic_missing)).contains("远端采集代理无法启动")
        );
        for ps_missing in [
            "Get-Item : Cannot find path 'C:\\pa\\agent.exe', ItemNotFoundException",
            "Get-Command : The term 'pa-agent' is not recognized, CommandNotFoundException",
            "'pa-agent.exe' is not recognized as an internal or external command",
            "无法将“pa-agent”项识别为 cmdlet、函数、脚本文件或可运行程序的名称。",
        ] {
            assert_eq!(classify_transport_error(eof, Some(ps_missing)), None);
            assert!(
                describe_transport_error(eof, Some(ps_missing)).contains("远端采集代理无法启动"),
                "failed to classify Windows diagnostic: {ps_missing}"
            );
        }
        assert_eq!(describe_transport_error(eof, None), eof);
    }

    #[test]
    fn preview_profile_is_explicit_and_host_is_restricted() {
        assert_eq!(profile_for_args(Vec::<OsString>::new()), Profile::Official);
        assert_eq!(profile_for_args(["capture.pcap".into()]), Profile::Official);
        assert_eq!(
            profile_for_args(["capture.pcap".into(), PREVIEW_FLAG.into()]),
            Profile::PreviewV4
        );
        assert!(Profile::PreviewV4.permits_host("remote-host"));
        for host in ["remote-host-ts", "user@remote-host", "other", "-remote-host"] {
            assert!(!Profile::PreviewV4.permits_host(host));
        }
        assert_eq!(Profile::Official.bridge_command().unwrap(), BRIDGE);
        assert_eq!(Profile::PreviewV4.bridge_command().unwrap(), PREVIEW_BRIDGE);
        let custom = Profile::custom(RemoteConfig {
            host: "2001:db8::1".into(),
            port: Some(2222),
            agent_bin: "/opt/pa/protocol-analyzer-agent".into(),
            state_dir: "/var/run/pa".into(),
            strict_host_key: false,
            auto_connect: false,
            live_tail_frames: crate::remote::config::DEFAULT_LIVE_TAIL_FRAMES,
            ssh_identity: "/tmp/id_ed25519".into(),
            service_start_command: String::new(),
        });
        assert!(custom.permits_host("2001:db8::1"));
        assert!(custom.permits_host("any-linux-box"));
        assert_eq!(
            custom.bridge_command().unwrap(),
            "'/opt/pa/protocol-analyzer-agent' bridge --state-dir '/var/run/pa'"
        );
        let cmd = ssh_command(OsStr::new("ssh"), "2001:db8::1", custom, "bridge");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "StrictHostKeyChecking=accept-new"));
        assert!(args.iter().any(|a| a == "ControlMaster=no"));
        assert!(args.iter().any(|a| a == "ControlPath=none"));
        assert!(args.iter().any(|a| a == "BatchMode=yes"));
        assert!(args.iter().any(|a| a == "ConnectTimeout=15"));
        assert!(args.iter().any(|a| a == "ServerAliveInterval=10"));
        assert!(args.iter().any(|a| a == "ServerAliveCountMax=3"));
        assert!(args.windows(2).any(|w| w == ["-p", "2222"]));
        assert!(args.windows(2).any(|w| w == ["-i", "/tmp/id_ed25519"]));
    }

    #[test]
    fn warning_prefix_never_masks_service_unavailable_or_missing_binary_and_broken_pipe_maps_cleanly()
    {
        let eof = "远端连接已关闭，未收到响应";
        let warning =
            "Warning: Permanently added 'example' (ED25519) to the list of known hosts.";
        let agent_missing =
            format!("{warning}\nprotocol-analyzer-agent: No such file or directory (os error 2)");
        assert_eq!(
            classify_transport_error(eof, Some(&agent_missing)),
            Some(Error::ServiceUnavailable)
        );
        let agent_refused =
            format!("{warning}\nprotocol-analyzer-agent: Connection refused (os error 111)");
        assert_eq!(
            classify_transport_error(eof, Some(&agent_refused)),
            Some(Error::ServiceUnavailable)
        );
        let sock_refused =
            format!("{warning}\nfailed to connect /run/protocol-analyzer/agent.sock: Connection refused");
        assert_eq!(
            classify_transport_error(eof, Some(&sock_refused)),
            Some(Error::ServiceUnavailable)
        );
        let ssh_refused =
            format!("{warning}\nssh: connect to host example port 22: Connection refused");
        assert_eq!(classify_transport_error(eof, Some(&ssh_refused)), None);

        let missing_bin = format!(
            "{warning}\nsh: /usr/local/libexec/protocol-analyzer/protocol-analyzer-agent: No such file or directory\nConnection to example closed."
        );
        assert_eq!(classify_transport_error(eof, Some(&missing_bin)), None);
        assert!(describe_transport_error(eof, Some(&missing_bin)).contains("远端采集代理无法启动"));

        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "管道已结束。"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let hello = Frame::new(json!({"id":"1","v":1,"op":"hello"})).unwrap();
        assert!(hello.idempotent_hello);
        assert!(!Frame::new(json!({"id":"1","v":1,"op":"start"})).unwrap().idempotent_hello);
        assert_eq!(
            exchange(&mut BrokenPipeWriter, &mut Cursor::new(Vec::new()), hello),
            Err(Error::Transport(eof.into()))
        );

        for (error, diag) in [
            ("SSH 超时；请检查主机身份、认证与远端服务", None),
            (eof, None),
            (eof, Some("")),
            (eof, Some("ssh: connect to host example port 22: Operation timed out")),
            (eof, Some("kex_exchange_identification: read: Connection reset by peer")),
            (eof, Some("ssh: connect to host example port 22: Connection refused")),
            ("Broken pipe (os error 32)", None),
        ] {
            assert!(
                is_transient_cold_connect_error(error, diag),
                "expected transient: {error:?} / {diag:?}"
            );
        }
        for (error, diag) in [
            (eof, Some("Permission denied (publickey).")),
            (eof, Some("Authentication failed")),
            (eof, Some("Host key verification failed.")),
            (eof, Some("ssh: Could not resolve hostname bad: Name or service not known")),
            (eof, Some("ssh: Could not resolve hostname bad: nodename nor servname provided")),
            (eof, Some("bash: line 1: protocol-analyzer-agent: command not found")),
            (eof, Some("protocol-analyzer-agent : The term 'protocol-analyzer-agent' is not recognized as the name of a cmdlet")),
            (eof, Some("protocol-analyzer-agent: No such file or directory")),
            (eof, Some("failed to connect /run/pa/agent.sock: Connection refused")),
            (eof, Some("invalid agent socket ownership or mode")),
            ("远端响应超过大小限制", None),
            ("response too large", None),
        ] {
            assert!(
                !is_transient_cold_connect_error(error, diag),
                "expected permanent: {error:?} / {diag:?}"
            );
        }
    }

    #[test]
    fn windows_remote_profile_uses_encoded_commands_and_honors_explicit_os() {
        use super::super::config::decoded_powershell;
        assert!(is_windows_remote_path(r"C:\Program Files\采集\agent.exe"));
        let windows = Profile::custom_profile(RemoteProfile {
            target_os: Some(RemoteTargetOs::Windows),
            config: RemoteConfig {
                host: "win-host".into(),
                agent_bin: "pa-agent".into(),
                state_dir: "Capture State".into(),
                ..RemoteConfig::default()
            },
        });
        assert!(windows.targets_windows());
        let bridge = windows.bridge_command().unwrap();
        assert!(decoded_powershell(&bridge).contains("$dir = 'Capture State'"));
        let ssh = ssh_command(OsStr::new("ssh"), "win-host", windows, &bridge);
        assert_eq!(ssh.get_args().last(), Some(OsStr::new(&bridge)));

        let inferred = Profile::custom(RemoteConfig {
            host: "win-host".into(),
            agent_bin: r"C:\Program Files\采集\agent.exe".into(),
            state_dir: "C:/我的数据/pcap".into(),
            ..RemoteConfig::default()
        });
        let start = decoded_powershell(&inferred.service_start("win-host").unwrap());
        assert!(start.contains("Start-Process -WindowStyle Hidden -FilePath"));
        assert!(start.contains(r"C:\Program Files\采集\agent.exe"));
        assert!(start.contains("C:/我的数据/pcap"));
        assert!(inferred.has_service_start());

        let linux = Profile::custom_profile(RemoteProfile {
            target_os: Some(RemoteTargetOs::Linux),
            config: RemoteConfig {
                agent_bin: "/opt/pa/agent.exe".into(),
                ..RemoteConfig::default()
            },
        });
        assert!(!linux.targets_windows());
        assert!(linux
            .bridge_command()
            .unwrap()
            .starts_with("'/opt/pa/agent.exe' bridge"));
    }

    #[test]
    fn windows_cold_discovery_validates_ipv4_and_preserves_readiness_classification() {
        let eof = "远端连接已关闭，未收到响应";
        assert_eq!(
            classify_transport_error_for_target(eof, Some(WINDOWS_AGENT_NOT_READY), true),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(
            classify_transport_error_for_target(
                eof,
                Some("protocol-analyzer-agent: connection refused (os error 10061)"),
                true
            ),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(
            classify_transport_error_for_target(eof, Some(WINDOWS_AGENT_NOT_READY), false),
            None
        );
        assert_eq!(
            classify_transport_error_for_target(eof, Some("ssh: refused (os error 10061)"), true),
            None
        );
        let value =
            parse_windows_host_interfaces(b"127.0.0.1\r\n192.0.2.1\r\n0.0.0.0\r\n192.0.2.1\r\n")
                .unwrap();
        assert_eq!(value["capture_permission"], "unknown");
        assert_eq!(value["interfaces"].as_array().unwrap().len(), 2);
        assert_eq!(value["interfaces"][0]["name"], "raw:192.0.2.1");
        assert_eq!(value["interfaces"][1]["name"], "raw:127.0.0.1");
        assert!(parse_windows_host_interfaces(b"::1\r\n").is_err());
        assert!(parse_windows_host_interfaces(b"192.0.2.1\n".repeat(513).as_slice()).is_err());
    }

    #[test]
    fn host_interface_response_is_bounded_and_never_claims_permission() {
        let v = parse_host_interfaces(br#"[{"ifname":"eth0","operstate":"UP","link_type":"ether"},{"ifname":"lo","operstate":"UNKNOWN","link_type":"loopback"}]"#).unwrap();
        assert_eq!(v["interfaces"][0]["name"], "eth0");
        assert_eq!(v["interfaces"][0]["hardware_type"], 1);
        assert_eq!(v["interfaces"][1]["hardware_type"], 772);
        assert_eq!(v["capture_permission"], "unknown");
        assert!(parse_host_interfaces(br#"[{"ifname":"eth0;bad","operstate":"UP"}]"#).is_err());
        assert!(parse_host_interfaces(&vec![b' '; HOST_INTERFACES_LIMIT as usize + 1]).is_err());
        assert!(parse_host_interfaces(
            br#"[{"ifname":"eth0","operstate":"UP"},{"ifname":"eth0","operstate":"DOWN"}]"#
        )
        .is_err());
        assert!(!OFFICIAL_SERVICE_START.contains("sudo"));
        assert!(OFFICIAL_SERVICE_START.contains("-lt 100"));
        assert!(!HOST_INTERFACES_COMMAND.contains("start"));
    }

    #[cfg(unix)]
    mod fake {
        use super::*;
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::PathBuf,
            time::{SystemTime, UNIX_EPOCH},
        };

        struct Fixture(PathBuf);

        impl Fixture {
            fn new(preamble: &str) -> Self {
                Self::with_bridge(preamble, BRIDGE)
            }

            fn with_bridge(preamble: &str, bridge: &str) -> Self {
                let path = std::env::temp_dir().join(format!(
                    "pa-ssh-fixture-{}-{}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos(),
                ));
                fs::create_dir(&path).unwrap();
                let script = path.join("ssh");
                let quoted_bridge = format!("'{}'", bridge.replace('\'', "'\\''"));
                let source = format!(
                    r##"#!/bin/sh
journal="${{0%/*}}/journal"
strict=0 batch=0 alias=0 control=0
for last do
  case "$last" in
  StrictHostKeyChecking=yes) strict=1;;
  BatchMode=yes) batch=1;;
  remote-host) alias=1;;
  ControlPath=none) control=1;;
  esac
done
[ "$strict$batch$alias$control" = 1111 ] && [ "$last" = {} ] || exit 20
{}
printf 'boot %s\n' "$$" >> "$journal"
while IFS= read -r message; do
  case "$message" in
    *'"op":"start"'*) printf 'start\n' >> "$journal"; exit 2;;
    *'"op":"stop"'*) printf 'stop\n' >> "$journal"; exit 3;;
    *'"op":"stall"'*) printf 'stall\n' >> "$journal"; IFS= read -r wait_for_pipe_close; exit 4;;
    *'"op":"missing"'*) printf '%s\n' '{{"v":1,"id":"1","ok":false,"error":{{"code":"not_found","message":"fixture"}}}}';;
    *) printf '{{"v":1,"id":"1","ok":true,"result":{{"pid":%s,"packets":"24","session_id":"same","state":"running"}}}}\n' "$$";;
  esac
done
"##,
                    quoted_bridge, preamble
                );
                fs::write(&script, source).unwrap();
                fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
                Self(path)
            }

            fn client(&self, idle: Duration, timeout: Duration) -> Client {
                Client::with_program(
                    "remote-host".into(),
                    self.0.join("ssh").into_os_string(),
                    idle,
                    timeout,
                )
                .unwrap()
            }

            fn journal(&self) -> String {
                fs::read_to_string(self.0.join("journal")).unwrap_or_default()
            }

            fn boots(&self) -> Vec<i32> {
                self.journal()
                    .lines()
                    .filter_map(|line| line.strip_prefix("boot "))
                    .filter_map(|pid| pid.parse().ok())
                    .collect()
            }

            fn wait_until(&self, predicate: impl Fn() -> bool) {
                let start = Instant::now();
                while !predicate() {
                    assert!(
                        start.elapsed() < Duration::from_secs(15),
                        "journal: {}",
                        self.journal()
                    );
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn local_job(client: &Client, op: &str) -> mpsc::Receiver<Reply> {
            let (tx, rx) = mpsc::sync_channel(1);
            client
                .submit(json!({"v":1,"id":"1","op":op}), tx, || {})
                .unwrap();
            rx
        }

        fn rpc(client: &Client, op: &str) -> Reply {
            local_job(client, op)
                .recv_timeout(Duration::from_secs(20))
                .unwrap()
        }

        #[cfg(unix)]
        fn is_exited(pid: i32) -> bool {
            // Only used with the PID recorded by this test's own bridge.
            unsafe {
                libc::kill(pid, 0) == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            }
        }

        #[test]
        fn bridge_reuses_one_child_after_success_and_after_remote_error() {
            let fixture = Fixture::new("");
            let client = fixture.client(IDLE_TIMEOUT, REQUEST_TIMEOUT);
            let first = rpc(&client, "hello").unwrap();
            assert!(
                matches!(rpc(&client, "missing"), Err(Error::Remote { code, .. }) if code == "not_found")
            );
            let second = rpc(&client, "status").unwrap();
            assert_eq!(first["pid"], second["pid"]);
            assert_eq!(fixture.boots().len(), 1);
            drop(client);
            fixture.wait_until(|| is_exited(fixture.boots()[0]));
        }

        #[test]
        fn closed_agent_bridge_preserves_the_actionable_missing_path_diagnostic() {
            let fixture = Fixture::new(
                "IFS= read -r request; printf '%s\\n' 'protocol-analyzer-agent: No such file or directory (os error 2)' >&2; exit 1",
            );
            let client = fixture.client(IDLE_TIMEOUT, REQUEST_TIMEOUT);
            assert!(matches!(
                rpc(&client, "hello"),
                Err(Error::ServiceUnavailable)
            ));
        }

        #[test]
        fn service_start_supports_any_valid_host_while_preview_stays_restricted() {
            for (profile, command) in [
                (Profile::PreviewV4, PREVIEW_SERVICE_START),
                (Profile::Official, OFFICIAL_SERVICE_START),
            ] {
                let fixture = Fixture::with_bridge("exit 0", command);
                let program = fixture.0.join("ssh");
                assert!(run_service(
                    "remote-host",
                    program.as_os_str(),
                    profile,
                    ServiceAction::Start,
                    &AtomicBool::new(false)
                )
                .is_ok());
                assert!(matches!(
                    run_service(
                        "-invalid",
                        program.as_os_str(),
                        profile,
                        ServiceAction::Start,
                        &AtomicBool::new(false)
                    ),
                    Err(Error::InvalidRequest(_))
                ));
            }
            assert!(Profile::PreviewV4.service_start("other").is_err());
            assert_eq!(
                Profile::Official.service_start("remote-host").unwrap(),
                OFFICIAL_SERVICE_START
            );
            assert_eq!(
                Profile::Official.service_start("any-host.example").unwrap(),
                OFFICIAL_SERVICE_START
            );
            let custom_no_cmd = Profile::custom(RemoteConfig::default());
            assert!(custom_no_cmd.has_service_start());
            let synthesized = custom_no_cmd.service_start("any-host").unwrap();
            assert!(synthesized.contains("nohup"));
            assert!(synthesized.contains("serve --state-dir"));
            assert!(synthesized.contains(crate::remote::config::DEFAULT_AGENT_BIN));
            assert!(synthesized.contains(crate::remote::config::DEFAULT_STATE_DIR));

            let custom_relative_dir = Profile::custom(RemoteConfig {
                state_dir: "relative/state".into(),
                service_start_command: String::new(),
                ..RemoteConfig::default()
            });
            assert!(!custom_relative_dir.has_service_start());
            assert!(custom_relative_dir.service_start("any-host").is_err());

            let custom_with_cmd = Profile::custom(RemoteConfig {
                service_start_command: "systemctl start pa-agent".into(),
                ..RemoteConfig::default()
            });
            assert_eq!(
                custom_with_cmd.service_start("any-host").unwrap(),
                "systemctl start pa-agent"
            );
        }

        #[test]
        fn service_restart_runs_custom_ssh_command_and_reports_failure() {
            let command = "systemctl restart pa-agent";
            let profile = Profile::custom(RemoteConfig {
                strict_host_key: true,
                service_start_command: command.into(),
                ..RemoteConfig::default()
            });
            assert_eq!(profile.service_restart("remote-host").unwrap(), command);
            assert!(profile.service_restart("-invalid").is_err());
            assert!(Profile::Official.service_restart("remote-host").is_err());
            assert!(Profile::PreviewV4.service_restart("remote-host").is_err());
            for (script, success) in [
                ("exit 0", true),
                ("printf 'old agent still running' >&2; exit 45", false),
            ] {
                let fixture = Fixture::with_bridge(script, command);
                let client = Client::with_profile(
                    "remote-host".into(),
                    fixture.0.join("ssh").into_os_string(),
                    IDLE_TIMEOUT,
                    REQUEST_TIMEOUT,
                    profile,
                )
                .unwrap();
                let (tx, rx) = mpsc::sync_channel(1);
                client
                    .submit_service(ServiceAction::Restart, tx, || {})
                    .unwrap();
                let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                if success {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(result, Err(Error::Transport(message))
                        if message.contains("重启失败") && message.contains("old agent still running")));
                }
            }
        }

        #[test]
        fn custom_service_start_classifies_binary_dir_mode_and_cap_net_raw_errors() {
            let cfg = RemoteConfig {
                strict_host_key: true,
                ..RemoteConfig::default()
            };
            let profile = Profile::custom(cfg);
            let cmd = profile.service_start("remote-host").unwrap();

            for (exit, stderr, expected_snippets) in [
                (
                    127,
                    "/opt/pa/agent: not found or not executable",
                    vec!["远端采集服务启动失败", "远端采集代理无法启动"],
                ),
                (
                    44,
                    "state directory must be an owned directory with mode 0700",
                    vec!["远端采集服务启动失败", "0700"],
                ),
                (
                    44,
                    "AF_PACKET capture requires CAP_NET_RAW: Operation not permitted",
                    vec!["远端采集服务启动失败", "CAP_NET_RAW", "管理员"],
                ),
            ] {
                let fixture = Fixture::with_bridge(
                    &format!("printf '%s\\n' '{stderr}' >&2; exit {exit}"),
                    &cmd,
                );
                let err = run_service(
                    "remote-host",
                    fixture.0.join("ssh").as_os_str(),
                    profile,
                    ServiceAction::Start,
                    &AtomicBool::new(false),
                )
                .unwrap_err();
                let Error::Transport(message) = err else {
                    panic!("expected Transport error, got {err:?}");
                };
                for needle in expected_snippets {
                    assert!(
                        message.contains(needle),
                        "expected {needle:?} in {message:?}"
                    );
                }
            }
        }

        #[test]
        fn official_failures_are_classified_without_revealing_stderr() {
            for (exit, code) in [
                (41, "unit_missing"),
                (42, "start_permission"),
                (43, "start_failed"),
                (44, "socket_not_ready"),
            ] {
                let fixture = Fixture::with_bridge(
                    &format!("printf 'private diagnostics' >&2; exit {exit}"),
                    OFFICIAL_SERVICE_START,
                );
                let err = run_service(
                    "remote-host",
                    fixture.0.join("ssh").as_os_str(),
                    Profile::Official,
                    ServiceAction::Start,
                    &AtomicBool::new(false),
                )
                .unwrap_err();
                assert!(
                    matches!(err, Error::Remote { code: actual, message } if actual == code && !message.contains("private"))
                );
            }
        }

        #[test]
        fn host_interface_preflight_uses_only_fixed_read_only_command() {
            let fixture = Fixture::with_bridge("printf '%s' '[{\"ifname\":\"eth0\",\"operstate\":\"UP\",\"link_type\":\"ether\"}]'; exit 0", HOST_INTERFACES_COMMAND);
            let program = fixture.0.join("ssh");
            let result = host_interfaces(
                "remote-host",
                program.as_os_str(),
                Profile::Official,
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(result["interfaces"][0]["name"], "eth0");
            assert_eq!(result["capture_permission"], "unknown");
            assert!(matches!(
                host_interfaces(
                    "-invalid",
                    program.as_os_str(),
                    Profile::Official,
                    &AtomicBool::new(false)
                ),
                Err(Error::InvalidRequest(_))
            ));
            assert!(matches!(
                host_interfaces(
                    "remote-host",
                    program.as_os_str(),
                    Profile::PreviewV4,
                    &AtomicBool::new(false)
                ),
                Err(Error::InvalidRequest(_))
            ));
        }

        #[test]
        fn windows_cold_preflight_executes_the_encoded_ipv4_command() {
            let profile = Profile::custom_profile(RemoteProfile {
                config: RemoteConfig {
                    host: "remote-host".into(),
                    strict_host_key: true,
                    ..RemoteConfig::default()
                },
                target_os: Some(RemoteTargetOs::Windows),
            });
            let command = powershell_encoded_command(WINDOWS_HOST_INTERFACES_SCRIPT).unwrap();
            let fixture = Fixture::with_bridge("printf '192.0.2.2\\r\\n'; exit 0", &command);
            let result = host_interfaces(
                "remote-host",
                fixture.0.join("ssh").as_os_str(),
                profile,
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(result["interfaces"][0]["name"], "raw:192.0.2.2");
            assert_eq!(result["capture_permission"], "unknown");
        }

        #[test]
        fn cancelling_service_start_does_not_report_success_or_retry() {
            let fixture = Fixture::with_bridge(
                "printf '%s\\n' \"$$\" > \"${0%/*}/started\"; exec sleep 30",
                PREVIEW_SERVICE_START,
            );
            let program = fixture.0.join("ssh");
            let cancel = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&cancel);
            let thread = thread::spawn(move || {
                run_service(
                    "remote-host",
                    program.as_os_str(),
                    Profile::PreviewV4,
                    ServiceAction::Start,
                    &flag,
                )
            });
            fixture.wait_until(|| {
                thread.is_finished()
                    || fs::read_to_string(fixture.0.join("started"))
                        .ok()
                        .is_some_and(|s| s.trim().parse::<i32>().is_ok())
            });
            assert!(!thread.is_finished(), "service exited before cancellation");
            let pid: i32 = fs::read_to_string(fixture.0.join("started"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            cancel.store(true, Ordering::Release);
            assert!(
                matches!(thread.join().unwrap(), Err(Error::Transport(message)) if message.contains("未确认"))
            );
            assert!(is_exited(pid));
        }

        #[test]
        fn preview_uses_only_the_fixed_bridge_across_reconnects() {
            let fixture = Fixture::with_bridge("", PREVIEW_BRIDGE);
            let client = Client::with_profile(
                "remote-host".into(),
                fixture.0.join("ssh").into_os_string(),
                Duration::from_millis(75),
                REQUEST_TIMEOUT,
                Profile::PreviewV4,
            )
            .unwrap();
            assert!(rpc(&client, "hello").is_ok());
            let first = fixture.boots()[0];
            fixture.wait_until(|| is_exited(first));
            assert!(rpc(&client, "status").is_ok());
            assert_eq!(fixture.boots().len(), 2);
            assert!(matches!(
                Client::with_profile(
                    "remote-host-ts".into(),
                    fixture.0.join("ssh").into_os_string(),
                    IDLE_TIMEOUT,
                    REQUEST_TIMEOUT,
                    Profile::PreviewV4,
                ),
                Err(Error::InvalidRequest(_))
            ));
        }

        #[test]
        fn lost_mutation_reply_cannot_replay_start_or_stop() {
            let fixture = Fixture::new("");
            let client = fixture.client(IDLE_TIMEOUT, REQUEST_TIMEOUT);
            for mutation in ["start", "stop"] {
                assert!(matches!(rpc(&client, mutation), Err(Error::Transport(_))));
                let status = rpc(&client, "status").unwrap();
                assert_eq!(status["session_id"], "same");
                assert_eq!(
                    fixture
                        .journal()
                        .lines()
                        .filter(|line| *line == mutation)
                        .count(),
                    1
                );
            }
            let last = *fixture.boots().last().unwrap();
            drop(client);
            fixture.wait_until(|| is_exited(last));
        }

        #[test]
        fn cancellation_and_deadline_reap_the_owned_bridge_before_reply() {
            for cancel in [true, false] {
                let fixture = Fixture::new("");
                let timeout = if cancel {
                    REQUEST_TIMEOUT
                } else {
                    Duration::from_secs(8)
                };
                let client = fixture.client(IDLE_TIMEOUT, timeout);
                let pid = rpc(&client, "hello").unwrap()["pid"].as_i64().unwrap() as i32;
                let response = local_job(&client, "stall");
                fixture.wait_until(|| fixture.journal().lines().any(|line| line == "stall"));
                let before = Instant::now();
                if cancel {
                    drop(client);
                    assert_eq!(
                        response.recv_timeout(Duration::from_secs(10)).unwrap(),
                        Err(Error::Cancelled)
                    );
                } else {
                    assert!(
                        matches!(response.recv_timeout(Duration::from_secs(12)).unwrap(), Err(Error::Transport(error)) if error.contains("超时"))
                    );
                    drop(client);
                }
                assert!(is_exited(pid), "owned bridge {pid} remained after response");
                assert_eq!(fixture.boots().len(), 1);
                eprintln!(
                    "{} after fixture logged request: {}ms",
                    if cancel { "cancel" } else { "deadline" },
                    before.elapsed().as_millis()
                );
            }
        }

        #[test]
        fn idle_bridge_reaps_and_only_reopens_for_the_next_read() {
            let fixture = Fixture::new("");
            let client = fixture.client(Duration::from_millis(80), REQUEST_TIMEOUT);
            let first = rpc(&client, "hello").unwrap();
            let pid = first["pid"].as_i64().unwrap() as i32;
            fixture.wait_until(|| is_exited(pid));
            assert_eq!(fixture.boots(), vec![pid]);
            let second = rpc(&client, "status").unwrap();
            let pid2 = second["pid"].as_i64().unwrap() as i32;
            assert_ne!(pid, pid2);
            assert_eq!(fixture.boots(), vec![pid, pid2]);
            drop(client);
            fixture.wait_until(|| is_exited(pid2));
        }

        #[test]
        fn cold_hello_retries_once_on_transient_failure_but_never_retries_non_hello_or_permanent_errors(
        ) {
            let transient_once = "if [ ! -f \"${0%/*}/once\" ]; then : > \"${0%/*}/once\"; printf 'boot %s\\n' \"$$\" >> \"$journal\"; IFS= read -r request; printf 'kex_exchange_identification: read: Connection reset by peer\\n' >&2; exit 255; fi";
            let fixture = Fixture::new(transient_once);
            let client = fixture.client(IDLE_TIMEOUT, Duration::from_secs(2));
            let reply = rpc(&client, "hello").unwrap();
            assert_eq!(reply["state"], "running");
            assert_eq!(fixture.boots().len(), 2);
            let live_pid = *fixture.boots().last().unwrap();
            drop(client);
            fixture.wait_until(|| is_exited(live_pid));

            let always_reset = Fixture::new(
                "printf 'boot %s\\n' \"$$\" >> \"$journal\"; IFS= read -r request; printf 'kex_exchange_identification: read: Connection reset by peer\\n' >&2; exit 255",
            );
            let client = always_reset.client(IDLE_TIMEOUT, Duration::from_secs(2));
            assert!(matches!(rpc(&client, "hello"), Err(Error::Transport(_))));
            assert_eq!(always_reset.boots().len(), 2);
            drop(client);

            for non_hello in ["status", "start"] {
                let fixture = Fixture::new(transient_once);
                let client = fixture.client(IDLE_TIMEOUT, Duration::from_secs(2));
                assert!(matches!(rpc(&client, non_hello), Err(Error::Transport(_))));
                assert_eq!(
                    fixture.boots().len(),
                    1,
                    "non-hello op {non_hello} must never retry"
                );
                drop(client);
            }

            for permanent_diag in [
                "Permission denied (publickey).",
                "Host key verification failed.",
            ] {
                let fixture = Fixture::new(&format!(
                    "printf 'boot %s\\n' \"$$\" >> \"$journal\"; IFS= read -r request; printf '%s\\n' '{permanent_diag}' >&2; exit 255"
                ));
                let client = fixture.client(IDLE_TIMEOUT, Duration::from_secs(2));
                assert!(matches!(rpc(&client, "hello"), Err(Error::Transport(_))));
                assert_eq!(
                    fixture.boots().len(),
                    1,
                    "permanent error {permanent_diag} must never retry"
                );
                drop(client);
            }

            let warning_and_missing = Fixture::new(
                "printf 'boot %s\\n' \"$$\" >> \"$journal\"; IFS= read -r request; exec >&-; sleep 0.03; printf '%s\\n%s\\n' \"Warning: Permanently added 'remote-host' (ED25519) to the list of known hosts.\" 'protocol-analyzer-agent: No such file or directory (os error 2)' >&2; exit 1",
            );
            let client = warning_and_missing.client(IDLE_TIMEOUT, Duration::from_secs(2));
            assert_eq!(rpc(&client, "hello"), Err(Error::ServiceUnavailable));
            assert_eq!(warning_and_missing.boots().len(), 1);
            drop(client);
        }
    }
}
