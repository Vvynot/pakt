//! Windows Packet Monitor 1.0, loaded only from System32. Enumeration uses
//! the OS-owned source specification verbatim when adding a network adapter.
//! An unsupported build fails closed and the raw IPv4 path stays available.
//! https://learn.microsoft.com/windows/win32/pktmon/pktmon-reference
use super::{CaptureError, ErrorKind, PktmonComponent};
use std::{ffi::c_void, ptr, sync::OnceLock};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub(super) type Handle = *mut c_void;
type Hr = i32;
#[repr(C)]
pub(super) struct Configuration {
    pub context: Handle,
    pub event: Option<unsafe extern "system" fn(Handle, *const c_void, u32)>,
    pub data: Option<unsafe extern "system" fn(Handle, *const Descriptor)>,
    pub multiplier: u16,
    pub truncation: u16,
}
#[repr(C)]
pub(super) struct Descriptor {
    pub data: *const u8,
    pub size: u32,
    pub metadata_offset: u32,
    pub packet_offset: u32,
    pub packet_length: u32,
    pub missed_write: u32,
    pub missed_read: u32,
}

pub(super) struct Api {
    initialize: unsafe extern "system" fn(u32, Handle, *mut Handle) -> Hr,
    uninitialize: unsafe extern "system" fn(Handle),
    sources: unsafe extern "system" fn(Handle, u32, u8, usize, *mut usize, Handle) -> Hr,
    create: unsafe extern "system" fn(Handle, *const u16, *mut Handle) -> Hr,
    add: unsafe extern "system" fn(Handle, *const c_void) -> Hr,
    stream: unsafe extern "system" fn(Handle, *const Configuration, *mut Handle) -> Hr,
    attach: unsafe extern "system" fn(Handle, Handle) -> Hr,
    active: unsafe extern "system" fn(Handle, u8) -> Hr,
    close_stream: unsafe extern "system" fn(Handle),
    close_session: unsafe extern "system" fn(Handle),
}

fn unavailable() -> CaptureError {
    CaptureError::new(
        ErrorKind::Unavailable,
        "系统不提供独立的以太网采集接口。请改选 IPv4 网卡。",
    )
}
fn result(hr: Hr, op: &str) -> Result<(), CaptureError> {
    match hr as u32 {
        0 => Ok(()),
        0x80070005 | 0x80070522 => Err(CaptureError::new(
            ErrorKind::PermissionDenied,
            "Windows 未允许本次采集。请以管理员身份打开分析器。",
        )),
        _ => Err(CaptureError::new(
            ErrorKind::Unavailable,
            format!("无法{op}（Windows {hr:#010X}）。可以改选 IPv4 网卡。"),
        )),
    }
}
impl Api {
    fn system() -> Result<&'static Api, CaptureError> {
        // Function addresses stay live for the lifetime of the process. In
        // particular, an asynchronous OS callback cannot outlive the DLL.
        static API: OnceLock<Result<Api, CaptureError>> = OnceLock::new();
        API.get_or_init(|| {
            let name: Vec<u16> = "Pktmonapi.dll\0".encode_utf16().collect();
            // SAFETY: fixed, nul-terminated system name, restricted search.
            let module = unsafe {
                LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if module.is_null() {
                return Err(unavailable());
            }
            macro_rules! proc {
                ($name:literal) => {{
                    // SAFETY: declarations mirror the documented Windows
                    // WINAPI signatures. No calls on partially resolved DLLs.
                    unsafe {
                        let entry =
                            GetProcAddress(module, concat!("PacketMonitor", $name, "\0").as_ptr())
                                .ok_or_else(unavailable)?;
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(entry)
                    }
                }};
            }
            Ok(Api {
                initialize: proc!("Initialize"),
                uninitialize: proc!("Uninitialize"),
                sources: proc!("EnumDataSources"),
                create: proc!("CreateLiveSession"),
                add: proc!("AddSingleDataSourceToSession"),
                stream: proc!("CreateRealtimeStream"),
                attach: proc!("AttachOutputToSession"),
                active: proc!("SetSessionActive"),
                close_stream: proc!("CloseRealtimeStream"),
                close_session: proc!("CloseSessionHandle"),
            })
        })
        .as_ref()
        .map_err(Clone::clone)
    }
}
pub(super) struct Session {
    api: &'static Api,
    monitor: Handle,
    session: Handle,
    output: Handle,
    active: bool,
    // Keep the original source specification alive through CloseSession.
    interfaces: Option<Sources>,
    config: Option<Box<Configuration>>,
}
impl Session {
    pub fn open() -> Result<Self, CaptureError> {
        let api = Api::system()?;
        let mut monitor = ptr::null_mut();
        // SAFETY: version 1.0, reserved NULL and a writable out handle.
        result(
            unsafe { (api.initialize)(0x0001_0000, ptr::null_mut(), &mut monitor) },
            "打开网卡",
        )?;
        if monitor.is_null() {
            return Err(unavailable());
        }
        Ok(Self {
            api,
            monitor,
            session: ptr::null_mut(),
            output: ptr::null_mut(),
            active: false,
            interfaces: None,
            config: None,
        })
    }
    fn sources(&self) -> Result<Sources, CaptureError> {
        // A changing adapter list may require growing the buffer repeatedly.
        let mut bytes = 0usize;
        for _ in 0..4 {
            let mut words = vec![0u64; bytes.div_ceil(8)];
            let mut needed = 0usize;
            let buffer = if words.is_empty() {
                ptr::null_mut()
            } else {
                words.as_mut_ptr().cast()
            };
            // SAFETY: size in bytes, pointers live for the call, never ask
            // to select hidden components. 1 = NetworkInterface.
            let hr = unsafe {
                (self.api.sources)(self.monitor, 1, 0, words.len() * 8, &mut needed, buffer)
            };
            if needed > words.len() * 8 {
                if needed > 16 * 1024 * 1024 {
                    return Err(unavailable());
                }
                bytes = needed;
                continue;
            }
            result(hr, "列出网络接口")?;
            if words.is_empty() {
                return Ok(Sources {
                    words,
                    offsets: Vec::new(),
                });
            }
            return Sources::parse(words);
        }
        Err(unavailable())
    }
    pub fn list(&self) -> Result<Vec<PktmonComponent>, CaptureError> {
        let sources = self.sources()?;
        Ok(sources.offsets.into_iter().map(|s| s.0).collect())
    }
    pub fn start(
        &mut self,
        name: &str,
        id: u32,
        config: Configuration,
    ) -> Result<(), CaptureError> {
        let sources = self.sources()?;
        let offset = sources
            .offsets
            .iter()
            .find(|item| item.0.id == id)
            .ok_or_else(|| {
                CaptureError::new(ErrorKind::Unavailable, "所选网卡已变化，请重新选择网卡。")
            })?
            .1;
        let spec = sources.words.as_ptr().cast::<u8>().wrapping_add(offset);
        self.interfaces = Some(sources);
        self.config = Some(Box::new(config));
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: this worker creates, owns and closes only its own handles.
        // All structs and the source list remain valid until the handles close.
        unsafe {
            let mut session = ptr::null_mut();
            result(
                (self.api.create)(self.monitor, name.as_ptr(), &mut session),
                "创建独立会话",
            )?;
            self.session = session;
            if self.session.is_null() {
                return Err(unavailable());
            }
            result((self.api.add)(self.session, spec.cast()), "选择网卡")?;
            let mut output = ptr::null_mut();
            result(
                (self.api.stream)(self.monitor, self.config.as_deref().unwrap(), &mut output),
                "创建实时流",
            )?;
            self.output = output;
            if self.output.is_null() {
                return Err(unavailable());
            }
            result((self.api.attach)(self.session, self.output), "连接实时流")?;
            result((self.api.active)(self.session, 1), "开始采集")?;
        }
        self.active = true;
        Ok(())
    }
    pub fn stop(&mut self) -> Result<(), CaptureError> {
        if !self.active {
            return Ok(());
        }
        // SAFETY: activation succeeded and this session has not been closed.
        result(
            unsafe { (self.api.active)(self.session, 0) },
            "停止本次采集",
        )?;
        self.active = false;
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
        // SAFETY: release in inverse order, including partial start failures.
        unsafe {
            if !self.output.is_null() {
                (self.api.close_stream)(self.output)
            }
            if !self.session.is_null() {
                (self.api.close_session)(self.session)
            }
            (self.api.uninitialize)(self.monitor)
        }
    }
}

// PACKETMONITOR_DATA_SOURCE_LIST is a flexible array of pointers into
// the caller's original buffer. Validate bounds before reading a descriptor.
struct Sources {
    words: Vec<u64>,
    offsets: Vec<(PktmonComponent, usize)>,
}
impl Sources {
    fn parse(words: Vec<u64>) -> Result<Self, CaptureError> {
        let base = words.as_ptr() as usize;
        // SAFETY: u64 has no uninitialized padding, buffer remains borrowed.
        let b = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) };
        let n32 = |at: usize| -> Result<u32, CaptureError> {
            Ok(u32::from_le_bytes(
                b.get(at..at + 4)
                    .ok_or_else(unavailable)?
                    .try_into()
                    .unwrap(),
            ))
        };
        let count = n32(0)? as usize;
        let ptr_size = std::mem::size_of::<usize>();
        let header = 4usize.next_multiple_of(ptr_size);
        if count > 8192 || header + count * ptr_size > b.len() {
            return Err(unavailable());
        }
        let mut offsets = Vec::with_capacity(count);
        let mut ids = std::collections::HashSet::new();
        for i in 0..count {
            let p = header + i * ptr_size;
            let address = usize::from_le_bytes(b[p..p + ptr_size].try_into().unwrap());
            let off = address.checked_sub(base).ok_or_else(unavailable)?;
            // Kind, WCHAR Name[64], WCHAR Description[128], id, secondary id,
            // parent id, presence bits, aligned 16-byte detail union.
            if off < header + count * ptr_size
                || off.checked_add(424).is_none_or(|end| end > b.len())
            {
                return Err(unavailable());
            }
            if n32(off)? != 1 {
                continue;
            }
            let read = |start: usize, len: usize| {
                let s: Vec<_> = b[start..start + len * 2]
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                String::from_utf16_lossy(&s).trim().to_owned()
            };
            let name = read(off + 4, 64);
            let description = read(off + 132, 128);
            let id = n32(off + 388)?;
            if id == 0 || !ids.insert(id) {
                continue;
            }
            let mac = if n32(off + 400)? & 8 == 8 {
                b[off + 408..off + 414]
                    .iter()
                    .map(|v| format!("{v:02X}"))
                    .collect::<Vec<_>>()
                    .join(":")
            } else {
                String::new()
            };
            let name = if name.is_empty() { description } else { name };
            offsets.push((PktmonComponent { id, name, mac }, off));
        }
        Ok(Self { words, offsets })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static EVENTS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    unsafe extern "system" fn initialize(_: u32, _: Handle, _: *mut Handle) -> Hr {
        -1
    }
    unsafe extern "system" fn finish(h: Handle) {
        assert_eq!(h as usize, 90);
        EVENTS.lock().unwrap().push("release")
    }
    unsafe extern "system" fn sources(
        _: Handle,
        kind: u32,
        hidden: u8,
        len: usize,
        needed: *mut usize,
        buf: Handle,
    ) -> Hr {
        if kind != 1 || hidden != 0 {
            return -1;
        }
        *needed = 440;
        if len < 440 {
            return -1;
        }
        let b = buf.cast::<u8>();
        *b = 1;
        b.add(8).cast::<usize>().write_unaligned(b.add(16) as usize);
        *b.add(16) = 1;
        *b.add(20) = b'W';
        *b.add(16 + 388) = 42;
        0
    }
    unsafe extern "system" fn new_session(_: Handle, _: *const u16, out: *mut Handle) -> Hr {
        *out = 91usize as Handle;
        0
    }
    unsafe extern "system" fn add(_: Handle, d: *const c_void) -> Hr {
        if *d.cast::<u8>().add(388) == 42 {
            0
        } else {
            -1
        }
    }
    unsafe extern "system" fn stream(_: Handle, _: *const Configuration, out: *mut Handle) -> Hr {
        *out = 92usize as Handle;
        0
    }
    unsafe extern "system" fn attach(_: Handle, _: Handle) -> Hr {
        0
    }
    unsafe extern "system" fn denied(_: Handle, _: Handle) -> Hr {
        0x80070005u32 as i32
    }
    unsafe extern "system" fn activate(h: Handle, start: u8) -> Hr {
        if h as usize != 91 {
            return -1;
        }
        EVENTS
            .lock()
            .unwrap()
            .push(if start == 1 { "start" } else { "stop" });
        0
    }
    unsafe extern "system" fn close_stream(h: Handle) {
        assert_eq!(h as usize, 92);
        EVENTS.lock().unwrap().push("stream")
    }
    unsafe extern "system" fn close_session(h: Handle) {
        assert_eq!(h as usize, 91);
        EVENTS.lock().unwrap().push("session")
    }
    static OK: Api = Api {
        initialize,
        uninitialize: finish,
        sources,
        create: new_session,
        add,
        stream,
        attach,
        active: activate,
        close_stream,
        close_session,
    };
    static DENIED: Api = Api {
        attach: denied,
        ..OK
    };
    fn session(api: &'static Api) -> Session {
        Session {
            api,
            monitor: 90usize as Handle,
            session: ptr::null_mut(),
            output: ptr::null_mut(),
            active: false,
            interfaces: None,
            config: None,
        }
    }
    fn config() -> Configuration {
        Configuration {
            context: ptr::null_mut(),
            event: None,
            data: None,
            multiplier: 1,
            truncation: 9000,
        }
    }
    #[test]
    fn stream_handles_close_in_reverse_order_even_after_partial_start() {
        let mut c = session(&OK);
        assert_eq!(c.list().unwrap()[0].name, "W");
        c.start("demo", 42, config()).unwrap();
        c.stop().unwrap();
        c.stop().unwrap();
        drop(c);
        assert_eq!(
            *EVENTS.lock().unwrap(),
            ["start", "stop", "stream", "session", "release"]
        );
        EVENTS.lock().unwrap().clear();
        let mut c = session(&DENIED);
        assert_eq!(
            c.start("demo", 42, config()).unwrap_err().kind,
            ErrorKind::PermissionDenied
        );
        drop(c);
        assert_eq!(*EVENTS.lock().unwrap(), ["stream", "session", "release"]);
    }
    #[test]
    fn invalid_adapter_pointers_are_never_passed_to_the_api() {
        assert!(Sources::parse(vec![1, 1]).is_err());
        assert!(Sources::parse(vec![1, u64::MAX]).is_err());
        assert!(Sources::parse(vec![10000]).is_err());
        assert!(Sources::parse(vec![0]).unwrap().offsets.is_empty());
    }
    #[test]
    fn skips_zero_and_duplicate_component_ids_without_discarding_valid_adapters() {
        let entries: &[(u32, &str)] = &[
            (0, "Zero"),
            (42, "Wi-Fi"),
            (42, "Wi-Fi Duplicate"),
            (77, "Ethernet"),
        ];
        let count = entries.len();
        let ptr_size = std::mem::size_of::<usize>();
        let header = 4usize.next_multiple_of(ptr_size);
        let desc_stride = 424usize;
        let data_start = (header + count * ptr_size).next_multiple_of(8);
        let total_bytes = data_start + count * desc_stride;
        let mut words = vec![0u64; total_bytes.div_ceil(8)];
        let base = words.as_mut_ptr() as usize;
        // SAFETY: `u64` has no padding and `words` is exclusively owned here.
        let b = unsafe {
            std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8)
        };
        b[0..4].copy_from_slice(&(count as u32).to_le_bytes());
        for (i, (id, name)) in entries.iter().enumerate() {
            let off = data_start + i * desc_stride;
            let addr = base + off;
            b[header + i * ptr_size..header + (i + 1) * ptr_size]
                .copy_from_slice(&addr.to_le_bytes());
            b[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
            for (j, ch) in name.encode_utf16().enumerate() {
                b[off + 4 + j * 2..off + 6 + j * 2].copy_from_slice(&ch.to_le_bytes());
            }
            b[off + 388..off + 392].copy_from_slice(&id.to_le_bytes());
        }
        let parsed = Sources::parse(words).expect("duplicate/zero IDs should be skipped");
        let list: Vec<(u32, String)> = parsed
            .offsets
            .into_iter()
            .map(|(comp, _)| (comp.id, comp.name))
            .collect();
        assert_eq!(
            list,
            vec![(42, "Wi-Fi".to_owned()), (77, "Ethernet".to_owned())]
        );
    }
}
