use crate::service::{self, Agent, Limits};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env,
    error::Error,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(unix)]
use std::{
    fs::DirBuilder,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
};
#[cfg(windows)]
use std::{
    fs::File,
    io::Read,
    net::{TcpListener, TcpStream},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
};

pub const VERSION: u64 = 1;
pub const MAX_REQUEST: usize = 8192;
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const MAX_BRIDGES: usize = 16;
const CONNECTION_IDLE: Duration = Duration::from_secs(60);
const READ_POLL_SLICE: Duration = Duration::from_millis(250);
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const SOCKET_NAME: &str = "agent.sock";
#[cfg(windows)]
const ENDPOINT_NAME: &str = "agent.endpoint";
#[cfg(windows)]
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const USAGE: &str = "usage: protocol-analyzer-agent serve --state-dir <absolute directory> [--quota-bytes <n>] [--segment-bytes <n>] [--auto-prune-stopped true|false] [--keep-stopped-index true|false] [--capture-interface <name>] | bridge --state-dir <absolute directory>";
#[cfg(windows)]
const USAGE: &str = "usage: protocol-analyzer-agent serve --state-dir <absolute directory> [--quota-bytes <n>] [--segment-bytes <n>] [--auto-prune-stopped true|false] [--capture-interface <name>] | bridge --state-dir <absolute directory>";
static TERMINATE: AtomicBool = AtomicBool::new(false);

pub fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().ok_or(USAGE)?;
    if mode == "--help" || mode == "-h" {
        println!("{USAGE}");
        return Ok(());
    }
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--state-dir")) {
        return Err(USAGE.into());
    }
    let state_dir = PathBuf::from(args.next().ok_or(USAGE)?);
    if !state_dir.is_absolute() {
        return Err("state directory must be absolute".into());
    }
    if mode == "bridge" && args.next().is_none() {
        return Ok(bridge(&state_dir)?);
    }
    if mode != "serve" {
        return Err(USAGE.into());
    }
    let mut limits = Limits::default();
    let mut capture_interfaces = Vec::new();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        let value = value.to_str().ok_or(USAGE)?;
        match flag.to_str() {
            Some("--auto-prune-stopped") => limits.auto_prune_stopped = value.parse()?,
            #[cfg(unix)]
            Some("--keep-stopped-index") => limits.keep_stopped_index = value.parse()?,
            Some("--quota-bytes") => limits.quota = value.parse()?,
            Some("--segment-bytes") => limits.segment = value.parse()?,
            Some("--capture-interface")
                if capture_interfaces.len() < 16 && service::valid_interface(value) =>
            {
                capture_interfaces.push(value.to_owned());
            }
            _ => return Err(USAGE.into()),
        }
    }
    limits.validate()?;
    serve(&state_dir, limits, capture_interfaces)
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path, create: bool) -> io::Result<()> {
    if create {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state directory must be an owned directory with mode 0700",
        ));
    }
    Ok(())
}

#[cfg(unix)]
extern "C" fn stop_signal(_: libc::c_int) {
    TERMINATE.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn serve(
    state_dir: &Path,
    limits: Limits,
    capture_interfaces: Vec<String>,
) -> Result<(), Box<dyn Error>> {
    // No process threads exist yet. All subsequently created files start private.
    unsafe { libc::umask(0o077) };
    ensure_private_dir(state_dir, true)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(state_dir.join("agent.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err("agent lock path must be a regular file".into());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "state directory already in use: {}",
            io::Error::last_os_error()
        )
        .into());
    }
    let path = state_dir.join(SOCKET_NAME);
    match fs::symlink_metadata(&path) {
        Ok(metadata)
            if metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() } =>
        {
            fs::remove_file(&path)?
        }
        Ok(_) => return Err("unexpected existing agent socket path".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let agent = Arc::new(Agent::open(state_dir, limits, capture_interfaces)?);
    // Create the socket with mode 0600 atomically so concurrent bridges never
    // observe a transient 0700 mode before `set_permissions` runs.
    unsafe { libc::umask(0o177) };
    let bound = UnixListener::bind(&path);
    unsafe { libc::umask(0o077) };
    let listener = bound?;
    let _socket = SocketPath(path.clone());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    if unsafe { libc::listen(listener.as_raw_fd(), MAX_BRIDGES as i32) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    listener.set_nonblocking(true)?;
    unsafe {
        libc::signal(
            libc::SIGTERM,
            stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGINT, stop_signal as *const () as libc::sighandler_t);
    }
    let clients = ClientTracker::new();
    let result = listen(listener, &agent, &clients);
    TERMINATE.store(true, Ordering::Relaxed);
    clients.wait_drain(SHUTDOWN_DRAIN);
    agent.shutdown()?;
    result.map_err(Into::into)
}

#[cfg(unix)]
struct SocketPath(PathBuf);
#[cfg(unix)]
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn listen(
    listener: UnixListener,
    agent: &Arc<Agent>,
    clients: &Arc<ClientTracker>,
) -> io::Result<()> {
    let mut watch = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !TERMINATE.load(Ordering::Relaxed) {
        if unsafe { libc::poll(&mut watch, 1, 100) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(permit) = clients.try_acquire(MAX_BRIDGES) {
                    let agent = Arc::clone(agent);
                    if let Err(error) = thread::Builder::new()
                        .name("agent-client".into())
                        .spawn(move || {
                            let _permit = permit;
                            let _ = serve_client(stream, &agent);
                        })
                    {
                        eprintln!("failed to spawn agent client thread: {error}");
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                ()
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Reject non-directories and NTFS reparse points (junctions, symlinks, mount points).
#[cfg(windows)]
pub(crate) fn ensure_windows_regular_dir(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state directory must be a regular non-reparse directory",
        ));
    }
    Ok(())
}

/// Apply a protected owner-only (+ LocalSystem) DACL to a regular file or directory.
#[cfg(windows)]
pub(crate) fn harden_windows_owner_only_acl(path: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
    use std::ptr;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        _attributes: u32,
    }
    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            sid_owner: *mut c_void,
            sid_group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    struct OwnedHandle(*mut c_void);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMem(*mut c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to modify ACL on a reparse point",
        ));
    }

    let mut path_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if path_wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains interior NUL character",
        ));
    }
    path_wide.push(0);

    let mut token_raw: *mut c_void = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle(token_raw);

    let mut needed = 0u32;
    if unsafe { GetTokenInformation(token.0, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed) }
        != 0
    {
        return Err(io::Error::other("unexpected TokenUser length query result"));
    }
    let query_err = io::Error::last_os_error();
    if query_err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER)
        || (needed as usize) < std::mem::size_of::<TokenUser>()
    {
        return Err(query_err);
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut token_buf = vec![0usize; words];
    let buf_len = u32::try_from(token_buf.len() * std::mem::size_of::<usize>())
        .map_err(|_| io::Error::other("TokenUser buffer size overflow"))?;
    let mut returned = 0u32;
    if unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_USER_CLASS,
            token_buf.as_mut_ptr().cast::<c_void>(),
            buf_len,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if (returned as usize) < std::mem::size_of::<TokenUser>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TokenUser buffer",
        ));
    }
    let user_sid_ptr = unsafe { &*(token_buf.as_ptr().cast::<TokenUser>()) }.user.sid;
    if user_sid_ptr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "process token has null user SID",
        ));
    }

    let mut sid_wstr: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user_sid_ptr, &mut sid_wstr) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sid_guard = LocalMem(sid_wstr.cast::<c_void>());
    if sid_wstr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ConvertSidToStringSidW returned null",
        ));
    }
    let mut sid_len = 0usize;
    while unsafe { *sid_wstr.add(sid_len) } != 0 {
        sid_len += 1;
    }
    let user_sid = String::from_utf16(unsafe { std::slice::from_raw_parts(sid_wstr, sid_len) })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 user SID"))?;
    if user_sid.is_empty()
        || !user_sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected characters in user SID",
        ));
    }

    let ace_flags = if metadata.is_dir() { "OICI" } else { "" };
    let sddl = format!("D:P(A;{ace_flags};FA;;;SY)(A;{ace_flags};FA;;;{user_sid})");
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sd: *mut c_void = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _sd_guard = LocalMem(sd);

    let mut dacl_present = 0i32;
    let mut dacl: *mut c_void = ptr::null_mut();
    let mut dacl_defaulted = 0i32;
    if unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if dacl_present == 0 || dacl.is_null() {
        return Err(io::Error::other("security descriptor did not contain a DACL"));
    }

    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

#[cfg(windows)]
fn ensure_private_dir(path: &Path, create: bool) -> io::Result<()> {
    if create {
        match fs::symlink_metadata(path) {
            Ok(_) => ensure_windows_regular_dir(path)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(path)?;
            }
            Err(error) => return Err(error),
        }
        ensure_windows_regular_dir(path)?;
        harden_windows_owner_only_acl(path)?;
    } else {
        ensure_windows_regular_dir(path)?;
    }
    Ok(())
}

/// Open and validate the leaf on the same handle before any reads or writes.
#[cfg(windows)]
pub(crate) fn open_windows_regular_file(
    path: &Path,
    options: &mut OpenOptions,
) -> io::Result<File> {
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;

    #[repr(C)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            file: std::os::windows::io::RawHandle,
            info: *mut ByHandleFileInformation,
        ) -> i32;
    }

    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = std::mem::MaybeUninit::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = unsafe { info.assume_init() }.attributes;
    if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to open a reparse point or directory as an agent file",
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn remove_stale_endpoint(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn generate_auth_token() -> io::Result<String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut std::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let mut bytes = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
            status as u32
        )));
    }
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        hex.push(DIGITS[(byte >> 4) as usize] as char);
        hex.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    Ok(hex)
}

#[cfg(windows)]
extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    TERMINATE.store(true, Ordering::Relaxed);
    1
}

#[cfg(windows)]
fn install_ctrl_handler() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

#[cfg(windows)]
struct EndpointPath(PathBuf);
#[cfg(windows)]
impl Drop for EndpointPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(windows)]
fn serve(
    state_dir: &Path,
    limits: Limits,
    capture_interfaces: Vec<String>,
) -> Result<(), Box<dyn Error>> {
    ensure_private_dir(state_dir, true)?;
    let _lock = open_windows_regular_file(
        &state_dir.join("agent.lock"),
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .share_mode(0),
    )
    .map_err(|error| format!("state directory already in use: {error}"))?;
    let endpoint_path = state_dir.join(ENDPOINT_NAME);
    let pending_path = state_dir.join("agent.endpoint.pending");
    // The exclusive state lock makes pre-existing endpoint leaves stale.
    remove_stale_endpoint(&endpoint_path)?;
    remove_stale_endpoint(&pending_path)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let token = generate_auth_token()?;
    let agent = Arc::new(Agent::open(state_dir, limits, capture_interfaces)?);
    install_ctrl_handler();
    let clients = ClientTracker::new();
    let auth_token = Arc::new(token);
    let mut file = open_windows_regular_file(
        &pending_path,
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0),
    )?;
    let pending = EndpointPath(pending_path);
    let written = writeln!(file, "{port} {auth_token}").and_then(|()| file.sync_data());
    drop(file);
    written?;
    harden_windows_owner_only_acl(&pending.0)?;
    fs::rename(&pending.0, &endpoint_path)?;
    let _endpoint = EndpointPath(endpoint_path);
    let result = listen(listener, &agent, &clients, &auth_token);
    TERMINATE.store(true, Ordering::Relaxed);
    clients.wait_drain(SHUTDOWN_DRAIN);
    agent.shutdown()?;
    result.map_err(Into::into)
}

#[cfg(windows)]
fn listen(
    listener: TcpListener,
    agent: &Arc<Agent>,
    clients: &Arc<ClientTracker>,
    auth_token: &Arc<String>,
) -> io::Result<()> {
    while !TERMINATE.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(permit) = clients.try_acquire(MAX_BRIDGES) {
                    let _ = stream.set_nodelay(true);
                    let agent = Arc::clone(agent);
                    let token = Arc::clone(auth_token);
                    if let Err(error) = thread::Builder::new()
                        .name("agent-client".into())
                        .spawn(move || {
                            let _permit = permit;
                            let _ = serve_client(stream, &agent, &token);
                        })
                    {
                        eprintln!("failed to spawn agent client thread: {error}");
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct ClientTracker {
    active: Mutex<usize>,
    changed: Condvar,
}

impl ClientTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(0),
            changed: Condvar::new(),
        })
    }

    fn try_acquire(self: &Arc<Self>, max: usize) -> Option<ClientPermit> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if *active >= max {
            return None;
        }
        *active += 1;
        Some(ClientPermit(Arc::clone(self)))
    }

    fn wait_drain(&self, grace: Duration) -> bool {
        let deadline = Instant::now() + grace;
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *active > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (guard, wait_result) = self
                .changed
                .wait_timeout(active, remaining)
                .unwrap_or_else(|e| e.into_inner());
            active = guard;
            if wait_result.timed_out() && *active > 0 {
                return false;
            }
        }
        true
    }
}

struct ClientPermit(Arc<ClientTracker>);
impl Drop for ClientPermit {
    fn drop(&mut self) {
        let mut active = self.0.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.0.changed.notify_all();
        }
    }
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[derive(Deserialize)]
struct Envelope {
    v: u64,
    id: String,
    op: String,
    #[serde(flatten)]
    args: serde_json::Map<String, Value>,
}

fn failure(id: &str, code: &str, message: &str) -> Value {
    json!({"v": VERSION, "id": id, "ok": false, "error": {"code": code, "message": message}})
}

fn answer(line: &[u8], agent: &Agent) -> Vec<u8> {
    let response = match serde_json::from_slice::<Envelope>(line) {
        Ok(envelope) if !valid_id(&envelope.id) => {
            failure("", "invalid_request", "invalid request ID")
        }
        Ok(envelope) if envelope.v != VERSION => failure(
            &envelope.id,
            "unsupported_version",
            "supported protocol version is 1",
        ),
        Ok(envelope) => match agent.dispatch(&envelope.op, envelope.args) {
            Ok(result) => json!({"v": VERSION, "id": envelope.id, "ok": true, "result": result}),
            Err(error) => failure(&envelope.id, error.code, &error.message),
        },
        Err(_) => failure("", "invalid_request", "invalid request envelope"),
    };
    let mut bytes = serde_json::to_vec(&response).expect("JSON response");
    if bytes.len() >= MAX_RESPONSE {
        bytes = serde_json::to_vec(&failure(
            response["id"].as_str().unwrap_or_default(),
            "response_limit",
            "response exceeds limit",
        ))
        .expect("JSON error response");
    }
    bytes.push(b'\n');
    bytes
}

#[cfg(any(windows, test))]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(unix)]
fn serve_client(mut stream: UnixStream, agent: &Agent) -> io::Result<()> {
    // The private directory and 0600 socket already ensure same filesystem UID.
    // A bridge may be in a different network/user namespace.
    // On BSD, an accepted stream can inherit the listener's nonblocking flag.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(CONNECTION_IDLE))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut bytes = Vec::new();
    while !TERMINATE.load(Ordering::Relaxed) {
        if !frame_stream_interruptible(
            &mut reader,
            &mut bytes,
            MAX_REQUEST,
            CONNECTION_IDLE,
            &TERMINATE,
        )? {
            break;
        }
        if TERMINATE.load(Ordering::Relaxed) {
            break;
        }
        stream.write_all(&answer(&bytes, agent))?;
    }
    Ok(())
}

#[cfg(windows)]
fn serve_client(mut stream: TcpStream, agent: &Agent, auth_token: &str) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(AUTH_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut bytes = Vec::new();
    if !frame_stream_interruptible(&mut reader, &mut bytes, 256, AUTH_TIMEOUT, &TERMINATE)? {
        return Ok(());
    }
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let expected = format!("AUTH {auth_token}");
    if !constant_time_eq(&bytes, expected.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid agent auth token",
        ));
    }
    stream.set_read_timeout(Some(CONNECTION_IDLE))?;
    while !TERMINATE.load(Ordering::Relaxed) {
        if !frame_stream_interruptible(
            &mut reader,
            &mut bytes,
            MAX_REQUEST,
            CONNECTION_IDLE,
            &TERMINATE,
        )? {
            break;
        }
        if TERMINATE.load(Ordering::Relaxed) {
            break;
        }
        stream.write_all(&answer(&bytes, agent))?;
    }
    Ok(())
}

#[cfg(unix)]
fn bridge(state_dir: &Path) -> io::Result<()> {
    ensure_private_dir(state_dir, false)?;
    let path = state_dir.join(SOCKET_NAME);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid agent socket ownership or mode",
        ));
    }
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(CONNECTION_IDLE))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut bytes = Vec::new();
    while frame(&mut stdin, &mut bytes, MAX_REQUEST)? {
        stream.write_all(&bytes)?;
        if !frame_stream(&mut reader, &mut bytes, MAX_RESPONSE, CONNECTION_IDLE)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agent closed the bridge",
            ));
        }
        stdout.write_all(&bytes)?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(windows)]
fn read_windows_endpoint(path: &Path) -> io::Result<String> {
    const MAX_ENDPOINT_BYTES: u64 = 4096;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_DELETE: u32 = 4;
    let file = open_windows_regular_file(
        path,
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE),
    )?;
    if file.metadata()?.len() > MAX_ENDPOINT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "agent endpoint exceeds 4 KiB",
        ));
    }
    let mut text = String::new();
    file.take(MAX_ENDPOINT_BYTES).read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(any(windows, test))]
fn parse_windows_endpoint(endpoint_text: &str) -> io::Result<(u16, &str)> {
    let mut parts = endpoint_text.split_whitespace();
    let port: u16 = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing endpoint port"))?
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid endpoint port"))?;
    let token = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing endpoint token"))?;
    if port == 0
        || token.len() != 64
        || !token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || parts.next().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed agent endpoint",
        ));
    }
    Ok((port, token))
}

#[cfg(windows)]
fn bridge(state_dir: &Path) -> io::Result<()> {
    ensure_private_dir(state_dir, false)?;
    let endpoint_text = read_windows_endpoint(&state_dir.join(ENDPOINT_NAME))?;
    let (port, token) = parse_windows_endpoint(&endpoint_text)?;
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(CONNECTION_IDLE))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.write_all(format!("AUTH {token}\n").as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut bytes = Vec::new();
    while frame(&mut stdin, &mut bytes, MAX_REQUEST)? {
        stream.write_all(&bytes)?;
        if !frame_stream(&mut reader, &mut bytes, MAX_RESPONSE, CONNECTION_IDLE)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agent closed the bridge",
            ));
        }
        stdout.write_all(&bytes)?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(unix)]
fn frame_stream(
    reader: &mut BufReader<UnixStream>,
    bytes: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
) -> io::Result<bool> {
    frame_with_deadline(reader, bytes, limit, timeout, None, |r, remaining| {
        r.get_ref()
            .set_read_timeout(Some(remaining.max(Duration::from_micros(1))))
    })
}

#[cfg(unix)]
fn frame_stream_interruptible(
    reader: &mut BufReader<UnixStream>,
    bytes: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<bool> {
    frame_with_deadline(reader, bytes, limit, timeout, Some(stop), |r, remaining| {
        r.get_ref()
            .set_read_timeout(Some(remaining.max(Duration::from_micros(1))))
    })
}

#[cfg(windows)]
fn frame_stream(
    reader: &mut BufReader<TcpStream>,
    bytes: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
) -> io::Result<bool> {
    frame_with_deadline(reader, bytes, limit, timeout, None, |r, remaining| {
        r.get_ref()
            .set_read_timeout(Some(remaining.max(Duration::from_micros(1))))
    })
}

#[cfg(windows)]
fn frame_stream_interruptible(
    reader: &mut BufReader<TcpStream>,
    bytes: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<bool> {
    frame_with_deadline(reader, bytes, limit, timeout, Some(stop), |r, remaining| {
        r.get_ref()
            .set_read_timeout(Some(remaining.max(Duration::from_micros(1))))
    })
}

fn frame_with_deadline<R: BufRead>(
    reader: &mut R,
    bytes: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
    stop: Option<&AtomicBool>,
    mut set_timeout: impl FnMut(&mut R, Duration) -> io::Result<()>,
) -> io::Result<bool> {
    bytes.clear();
    let deadline = Instant::now() + timeout;
    loop {
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return if bytes.is_empty() {
                Ok(false)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "agent shutting down",
                ))
            };
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "frame read deadline exceeded",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "frame read deadline exceeded",
            ));
        }
        let slice = if stop.is_some() {
            remaining.min(READ_POLL_SLICE)
        } else {
            remaining
        };
        set_timeout(reader, slice)?;
        let block = match reader.fill_buf() {
            Ok(block) => block,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if stop.is_some() && Instant::now() < deadline {
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "frame read deadline exceeded",
                ));
            }
            Err(error) => return Err(error),
        };
        if block.is_empty() {
            return if bytes.is_empty() {
                Ok(false)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing frame terminator",
                ))
            };
        }
        let end = block.iter().position(|byte| *byte == b'\n');
        let count = end.map_or(block.len(), |at| at + 1);
        if bytes.len() + count > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame exceeds byte limit",
            ));
        }
        bytes.extend_from_slice(&block[..count]);
        reader.consume(count);
        if end.is_some() {
            return Ok(true);
        }
    }
}

fn frame(reader: &mut impl BufRead, bytes: &mut Vec<u8>, limit: usize) -> io::Result<bool> {
    bytes.clear();
    loop {
        let block = match reader.fill_buf() {
            Ok(block) => block,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if block.is_empty() {
            return if bytes.is_empty() {
                Ok(false)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing frame terminator",
                ))
            };
        }
        let end = block.iter().position(|byte| *byte == b'\n');
        let count = end.map_or(block.len(), |at| at + 1);
        if bytes.len() + count > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame exceeds byte limit",
            ));
        }
        bytes.extend_from_slice(&block[..count]);
        reader.consume(count);
        if end.is_some() {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        constant_time_eq, frame, frame_stream, frame_stream_interruptible, ClientTracker,
    };
    use std::io::{BufRead, BufReader, Cursor, ErrorKind};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn frame_retries_on_interrupted_fill_buf() {
        struct FlakyReader<'a> {
            interrupts: usize,
            inner: Cursor<&'a [u8]>,
        }
        impl std::io::Read for FlakyReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.inner.read(buf)
            }
        }
        impl BufRead for FlakyReader<'_> {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.interrupts > 0 {
                    self.interrupts -= 1;
                    return Err(std::io::Error::new(ErrorKind::Interrupted, "EINTR"));
                }
                self.inner.fill_buf()
            }
            fn consume(&mut self, amt: usize) {
                self.inner.consume(amt);
            }
        }
        let mut reader = FlakyReader {
            interrupts: 2,
            inner: Cursor::new(b"hello\n"),
        };
        let mut bytes = Vec::new();
        assert!(frame(&mut reader, &mut bytes, 32).unwrap());
        assert_eq!(bytes, b"hello\n");
        assert_eq!(reader.interrupts, 0);
    }

    #[test]
    fn client_tracker_wait_drain_waits_for_active_permits_and_respects_grace() {
        let tracker = ClientTracker::new();
        let permit = tracker.try_acquire(1).expect("first permit");
        assert!(tracker.try_acquire(1).is_none(), "limit enforced");
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(permit);
        });
        let started = Instant::now();
        assert!(tracker.wait_drain(Duration::from_secs(2)));
        assert!(started.elapsed() < Duration::from_secs(1));
        handle.join().unwrap();

        let _held = tracker.try_acquire(1).expect("re-acquire after drain");
        let started = Instant::now();
        assert!(!tracker.wait_drain(Duration::from_millis(80)));
        assert!(started.elapsed() >= Duration::from_millis(70));
    }

    #[cfg(unix)]
    #[test]
    fn frame_stream_interruptible_exits_promptly_on_stop_signal() {
        use std::os::unix::net::UnixStream;
        let (_writer, reader_stream) = UnixStream::pair().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            trigger.store(true, Ordering::Relaxed);
        });
        let mut reader = BufReader::new(reader_stream);
        let mut bytes = Vec::new();
        let started = Instant::now();
        let got = frame_stream_interruptible(
            &mut reader,
            &mut bytes,
            64,
            Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        assert!(!got);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "idle connection should exit promptly on stop signal, took {:?}",
            started.elapsed()
        );
        handle.join().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn frame_stream_interruptible_exits_promptly_on_stop_signal_tcp() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        let (reader_stream, _) = listener.accept().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            trigger.store(true, Ordering::Relaxed);
        });
        let mut reader = BufReader::new(reader_stream);
        let mut bytes = Vec::new();
        let started = Instant::now();
        let got = frame_stream_interruptible(
            &mut reader,
            &mut bytes,
            64,
            Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        assert!(!got);
        assert!(started.elapsed() < Duration::from_secs(2));
        handle.join().unwrap();
    }

    #[test]
    fn constant_time_eq_compares_bytes_accurately() {
        assert!(constant_time_eq(b"AUTH abcdef", b"AUTH abcdef"));
        assert!(!constant_time_eq(b"AUTH abcdef", b"AUTH abcdeg"));
        assert!(!constant_time_eq(b"AUTH abcdef", b"AUTH abcde"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn frames_have_explicit_bounds_and_require_terminators() {
        let mut reader = BufReader::with_capacity(2, Cursor::new(b"abc\nx\nincomplete"));
        let mut bytes = Vec::new();
        assert!(frame(&mut reader, &mut bytes, 4).unwrap());
        assert_eq!(bytes, b"abc\n");
        assert!(frame(&mut reader, &mut bytes, 4).unwrap());
        assert_eq!(bytes, b"x\n");
        assert_eq!(
            frame(&mut reader, &mut bytes, 12).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        let mut reader = BufReader::with_capacity(2, Cursor::new(b"abcd\n"));
        assert_eq!(
            frame(&mut reader, &mut bytes, 4).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert!(bytes.len() <= 4);
    }

    #[cfg(unix)]
    #[test]
    fn slow_partial_reads_hit_whole_frame_monotonic_deadline() {
        use std::{
            io::Write,
            os::unix::net::UnixStream,
            thread,
            time::{Duration, Instant},
        };
        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..12 {
                if writer.write_all(b"a").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(35));
            }
            let _ = writer.write_all(b"\n");
        });

        let mut reader = BufReader::new(reader_stream);
        let mut bytes = Vec::new();
        let started = Instant::now();
        let err =
            frame_stream(&mut reader, &mut bytes, 64, Duration::from_millis(120)).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_millis(350),
            "slow trickle bypassed whole-frame deadline (elapsed {elapsed:?})"
        );
        let _ = handle.join();

        // A fast multi-chunk frame within the deadline succeeds cleanly.
        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            writer.write_all(b"hello ").unwrap();
            thread::sleep(Duration::from_millis(10));
            writer.write_all(b"world\n").unwrap();
        });
        let mut reader = BufReader::new(reader_stream);
        let mut bytes = Vec::new();
        assert!(frame_stream(&mut reader, &mut bytes, 64, Duration::from_millis(500)).unwrap());
        assert_eq!(bytes, b"hello world\n");
        handle.join().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn slow_partial_reads_hit_whole_frame_monotonic_deadline_tcp() {
        use std::{
            io::Write,
            net::{TcpListener, TcpStream},
            thread,
            time::{Duration, Instant},
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut writer = TcpStream::connect(addr).unwrap();
            for _ in 0..12 {
                if writer.write_all(b"a").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(35));
            }
            let _ = writer.write_all(b"\n");
        });
        let (reader_stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(reader_stream);
        let mut bytes = Vec::new();
        let started = Instant::now();
        let err =
            frame_stream(&mut reader, &mut bytes, 64, Duration::from_millis(120)).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(elapsed < Duration::from_millis(350));
        let _ = handle.join();
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::parse_windows_endpoint;

    #[test]
    fn endpoint_accepts_only_a_loopback_port_and_lowercase_hex_token() {
        let token = "a0".repeat(32);
        let valid = format!("32768 {token}\r\n");
        assert_eq!(
            parse_windows_endpoint(&valid).unwrap(),
            (32768, token.as_str())
        );
        for invalid in [
            format!("32768 {}", token.to_ascii_uppercase()),
            format!("32768 {}", &token[..63]),
            format!("32768 {token} extra"),
            format!("32768 {token}0"),
            format!("0 {token}"),
            format!("65536 {token}"),
        ] {
            assert!(parse_windows_endpoint(&invalid).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn endpoint_read_rejects_oversize_file() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("pa-endpoint-test-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, &[b' '; 4097]).unwrap();
        drop(file);
        let result = super::read_windows_endpoint(&path);
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_dir_and_file_acl_hardening_succeed_and_reject_non_dir() {
        let dir = std::env::temp_dir().join(format!("pa-win-acl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        super::ensure_private_dir(&dir, true).unwrap();
        super::ensure_private_dir(&dir, false).unwrap();
        let file = dir.join("agent.endpoint");
        std::fs::write(&file, b"32768 ").unwrap();
        super::harden_windows_owner_only_acl(&file).unwrap();
        assert_eq!(
            super::ensure_windows_regular_dir(&file).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
