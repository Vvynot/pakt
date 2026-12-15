#[cfg(test)]
use crate::remote::range_view::Field;
use crate::remote::{
    feed::SourceId,
    range_view::{
        Data, Detail, Failure, Filter, LocalClock, PagedAnalytics, ProtocolBucket,
        ProtocolBucketPage, ReplayPoint, Request, Row, Rows, Scope,
    },
    shared_view::TimeBounds,
};
use crate::source::{
    cidr_bounds,
    packet_filter::{AddressKind, DecodedField, FilterPredicate, FilterRelation, PacketFilterSet, TopologyExclusion, UnknownField},
    write_capture_new, Address, AddressDirection, AddressMatcher, SavedCaptureReceipt,
};
use protocol_analyzer_paged_history::{
    active::CommittedPrefix,
    cache::{CacheOutcome, CachePolicy},
    recording::{Identity, RECORDING_FILE},
    workbench::{
        Fact, Inventory, ListRow, LocalHistory, PagingUnavailable, Predicate, Query, QueryExpr, Side,
    },
};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(any(target_os = "macos", test))]
use std::sync::atomic::AtomicU64;
use std::{
    ffi::OsStr,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
};
#[cfg(target_os = "macos")]
use std::{io, os::unix::fs::DirBuilderExt};

const ENABLE: &str = "PROTOCOL_ANALYZER_LOCAL_PAGED";
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const ENABLE_CAPTURE: &str = "PROTOCOL_ANALYZER_LOCAL_PAGED_CAPTURE";
pub const PROFILE: &str = "local-paged";
pub const AUTO_PAGED_MIN_BYTES: u64 = 1_048_576;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn paged_capture_enabled() -> bool {
    std::env::var_os(ENABLE_CAPTURE).as_deref() == Some(OsStr::new("1"))
        || std::env::args_os().any(|arg| arg == "--paged-capture")
}

pub fn default_cache_root() -> Option<PathBuf> {
    if std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_some()||std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_some(){
        if let Some(root)=std::env::var_os("PROTOCOL_ANALYZER_QA_CACHE").map(PathBuf::from).filter(|p|p.is_absolute()){
            return Some(root.join("history-v5"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        if !home.is_absolute() {
            return None;
        }
        Some(
            home.join("Library")
                .join("Caches")
                .join("Protocol Analyzer")
                .join("history-v5"),
        )
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Some(local_app_data.join("Protocol Analyzer").join("history-v5"));
        }
        let temp = std::env::temp_dir();
        temp.is_absolute()
            .then(|| temp.join("protocol-analyzer-history-v5"))
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Some(xdg.join("protocol-analyzer").join("history-v5"));
        }
        if let Some(home) = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Some(
                home.join(".cache")
                    .join("protocol-analyzer")
                    .join("history-v5"),
            );
        }
        let temp = std::env::temp_dir();
        temp.is_absolute()
            .then(|| temp.join("protocol-analyzer-history-v5"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    Classic,
    Pcapng,
}

fn sniff_capture_format(path: &Path) -> Option<CaptureFormat> {
    use std::io::Read;
    let mut magic = [0; 4];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .ok()?;
    match magic {
        [0x0a, 0x0d, 0x0d, 0x0a] => Some(CaptureFormat::Pcapng),
        [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xc3, 0xd4]
        | [0x4d, 0x3c, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0x3c, 0x4d] => Some(CaptureFormat::Classic),
        _ => None,
    }
}

fn should_page_with_size(
    size: u64,
    env: Option<&OsStr>,
    override_mode: Option<bool>,
    auto_default: bool,
) -> bool {
    match override_mode {
        Some(value) => return value,
        None => {}
    }
    match env {
        Some(value) if value == OsStr::new("0") => return false,
        Some(value) if value == OsStr::new("1") => return true,
        _ => {}
    }
    auto_default && size >= AUTO_PAGED_MIN_BYTES
}

/// Decide whether `path` should open through the SQLite paged workbench.
/// `override_mode` allows deterministic testing without mutating global env vars.
pub fn should_page_file(path: &Path, override_mode: Option<bool>) -> Option<CaptureFormat> {
    let env = std::env::var_os(ENABLE);
    let size = fs::metadata(path).ok()?.len();
    if !should_page_with_size(size, env.as_deref(), override_mode, !cfg!(test)) {
        return None;
    }
    sniff_capture_format(path)
}

#[derive(Debug)]
pub enum ImportError {
    Unavailable(String),
    Failed(String),
}

impl From<String> for ImportError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<Box<dyn std::error::Error + Send + Sync>> for ImportError {
    fn from(error: Box<dyn std::error::Error + Send + Sync>) -> Self {
        use protocol_analyzer_core::FileStreamError;
        if error.is::<PagingUnavailable>()
            || matches!(
                error.downcast_ref::<FileStreamError>(),
                Some(FileStreamError::Unsupported(_))
            )
        {
            Self::Unavailable(error.to_string())
        } else {
            Self::Failed(error.to_string())
        }
    }
}

#[derive(Clone)]
pub struct Section {
    pub id: u32,
    pub bounds: TimeBounds,
    pub frames: u64,
    // The section slice travels through RangeView unchanged. Its first section
    // carries the original opened by the import worker to ViewportProvider.
    sealed_original: Option<Arc<SealedOriginal>>,
}

impl Section{
    pub(crate) fn remote(bounds:TimeBounds, frames:u64)->Self{
        Self{id:0,bounds,frames,sealed_original:None}
    }
}
const ACTIVE_SCRATCH_PREFIX: &str = "pa-workbench-local-";

#[cfg(target_os = "macos")]
struct Scratch {
    root: PathBuf,
    identity: (u64, u64),
    removed: Mutex<bool>,
}

#[cfg(target_os = "macos")]
impl Scratch {
    fn create() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "{ACTIVE_SCRATCH_PREFIX}{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let metadata = fs::symlink_metadata(&root).inspect_err(|_| {
            let _ = fs::remove_dir(&root);
        })?;
        let scratch = Self {
            root,
            identity: (metadata.dev(), metadata.ino()),
            removed: Mutex::new(false),
        };
        fs::create_dir(scratch.root.join("active"))?;
        Ok(scratch)
    }

    fn directory(&self) -> PathBuf {
        self.root.join("active").join("history")
    }

    fn remove(&self) {
        let mut removed = self
            .removed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if *removed {
            return;
        }
        let cleanup = (|| -> io::Result<()> {
            let metadata = match fs::symlink_metadata(&self.root) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                other => other?,
            };
            if (metadata.dev(), metadata.ino()) != self.identity || !metadata.is_dir() {
                return Err(io::Error::other("分页临时目录的身份已变化"));
            }
            match fs::rename(self.root.join("active"), self.root.join("retired")) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            fs::remove_dir_all(&self.root)
        })();
        match cleanup {
            Ok(()) => *removed = true,
            Err(error) => eprintln!("无法清理本机分页临时目录 {}：{error}", self.root.display()),
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Scratch {
    fn drop(&mut self) {
        self.remove();
    }
}

pub struct Recording {
    // Only the viewport worker locks this reader. Export jobs clone the Arc
    // solely to keep a scratch index and the cache lease alive until opened.
    pub(crate) history: Arc<Mutex<LocalHistory>>,
    pub directory: PathBuf,
    save_source: Arc<SealedOriginal>,
    pub is_pcapng: bool,
    pub sections: Arc<[Section]>,
    pub frames: u64,
    pub inventory: Inventory,
    #[allow(dead_code)]
    pub cache_outcome: CacheOutcome,
}

impl Recording {
    #[cfg(test)]
    pub fn open_cached(path: &Path, cache_root: Option<&Path>) -> Result<Self, ImportError> {
        Self::open_with_progress(path, cache_root, &Default::default())
    }

    pub fn open_with_progress(
        path: &Path,
        cache_root: Option<&Path>,
        progress: &protocol_analyzer_paged_history::import::ImportControl,
    ) -> Result<Self, ImportError> {
        #[cfg(any(target_os="macos",target_os="linux"))]
        let hold=if let Some(parent)=path.canonicalize().ok().as_deref().and_then(Path::parent){
            crate::source::managed_lease::shared_managed_directory(parent, |dir,_|{
                crate::recording_staging::ReservedCapture::validate_sealed_directory(dir)
            }).map_err(|e|format!("无法锁定本机录制。{e}"))?
        }else{None};
        let opened = LocalHistory::open_with_progress(path, cache_root, CachePolicy::default(), progress)?;
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_some() {
            eprintln!("MEMORY_PROBE_CACHE={}", opened.outcome.as_str());
        }
        #[cfg(feature = "qa-resident")]
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_some() {
            eprintln!("SCREENSHOT_CACHE={}", opened.outcome.as_str());
        }
        let directory = opened
            .store_dir
            .canonicalize()
            .map_err(|error| error.to_string())?;
        let raw_path = directory.join(RECORDING_FILE);
        let file = fs::File::open(&raw_path).map_err(|error| error.to_string())?;
        let stamp = Identity::of(&file)?;
        let modified = file
            .metadata()
            .and_then(|meta| meta.modified())
            .map_err(|error| error.to_string())?;
        // Both history queries validate the canonical segment identity. Check
        // that the independently opened descriptor still matches that path.
        let catalog = opened.history.catalog()?;
        let inventory = opened.history.inventory()?;
        if stamp != Identity::of(&fs::File::open(&raw_path).map_err(|error| error.to_string())?)?
            || stamp != Identity::of(&file)?
        {
            return Err("分页原始录制已更改".to_owned().into());
        }
        let save_source = Arc::new(SealedOriginal {
            #[cfg(any(target_os="macos",target_os="linux"))] _hold:hold,
            file: Mutex::new(file),
            stamp,
            modified,
            directory,
            cache_root: cache_root.map(Path::to_path_buf),
        });
        let mut sections = catalog
            .sections
            .into_iter()
            .map(|section| -> Result<Section, String> {
                Ok(Section {
                    id: section.section,
                    bounds: TimeBounds::new(section.first_ns, section.last_ns)?,
                    frames: section.frames,
                    sealed_original: None,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(first) = sections.first_mut() {
            first.sealed_original = Some(Arc::clone(&save_source));
        }
        Ok(Self {
            history: Arc::new(Mutex::new(opened.history)),
            directory: opened.store_dir,
            save_source,
            is_pcapng: catalog.is_pcapng,
            sections: sections.into(),
            frames: catalog.frames,
            inventory,
            cache_outcome: opened.outcome,
        })
    }

    pub fn offline_format(&self) -> &'static str {
        if self.is_pcapng || self.inventory.format == "pcapng" {
            "pcapng"
        } else {
            "pcap"
        }
    }

    pub fn offline_metadata_origin(&self) -> Option<protocol_analyzer_core::MetadataOrigin> {
        match self.inventory.metadata_origin.as_deref() {
            Some("live backend") => Some(protocol_analyzer_core::MetadataOrigin::LiveBackend),
            Some("recorded in file") => {
                Some(protocol_analyzer_core::MetadataOrigin::RecordedInFile)
            }
            _ => None,
        }
    }

    pub fn offline_quality(&self) -> protocol_analyzer_core::Quality {
        self.inventory
            .quality
            .clone()
            .unwrap_or(protocol_analyzer_core::Quality {
                dropped: protocol_analyzer_core::Knowledge::Unknown,
                filtered: protocol_analyzer_core::Knowledge::Unknown,
                application_dropped: protocol_analyzer_core::Knowledge::Unknown,
                truncated: 0,
            })
    }

    #[cfg(test)]
    pub fn save_original(&self, destination: &Path) -> Result<(), String> {
        execute_paged_save_job(
            PagedSaveJob(PagedSaveSource::Sealed(Arc::clone(&self.save_source))),
            destination,
        )
        .map(|_| ())
    }

    pub fn prepare_selection_export(
        &self,
        selection: Scope,
    ) -> Result<LocalSelectionExportJob, String> {
        let _ = scope(&self.sections, self.frames, &selection)?;
        Ok(LocalSelectionExportJob {
            history: Default::default(),
            source: ExportReader::Sealed {
                _owner: self.history.clone(),
            },
            store_dir: Some(self.directory.clone()),
            cache_root: self.save_source.cache_root.clone(),
            sections: Arc::clone(&self.sections),
            frames: self.frames,
            scope: selection,
        })
    }

    pub fn source(&self) -> SourceId {
        SourceId {
            host: String::new(),
            profile: PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: self
                .directory
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into(),
            interface: "离线文件".into(),
        }
    }
}

/// Pins the verified original or a committed, append-only recording prefix.
pub struct PagedSaveJob(PagedSaveSource);

enum PagedSaveSource {
    Sealed(Arc<SealedOriginal>),
    Active(CommittedPrefix),
}

struct SealedOriginal {
    #[cfg(any(target_os="macos",target_os="linux"))]
    _hold: Option<crate::source::managed_lease::ManagedRecordLease>,
    file: Mutex<fs::File>,
    stamp: Identity,
    modified: std::time::SystemTime,
    directory: PathBuf,
    cache_root: Option<PathBuf>,
}

impl SealedOriginal {
    fn check(&self, file: &fs::File) -> Result<(), String> {
        #[cfg(unix)]
        let identity_changed = Identity::of(file).map_err(|error| error.to_string())? != self.stamp;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        // An unlinked scratch file remains readable through the pinned handle.
        #[cfg(unix)]
        let linked_identity_changed = identity_changed && metadata.nlink() != 0;
        // Windows cache cleanup can clear the read-only attribute on this
        // pinned handle. The content length and last-write timestamp remain.
        #[cfg(not(unix))]
        let linked_identity_changed = false;
        if metadata.len() != self.stamp.len()
            || metadata.modified().map_err(|error| error.to_string())? != self.modified
            || linked_identity_changed
        {
            return Err("分页原始录制已更改".into());
        }
        Ok(())
    }
}

impl PagedSaveJob {
    pub(super) fn sealed(sections: &[Section]) -> Result<Self, String> {
        sections
            .first()
            .and_then(|section| section.sealed_original.as_ref())
            .map(|source| Self(PagedSaveSource::Sealed(Arc::clone(source))))
            .ok_or_else(|| "本机原始录制已关闭".into())
    }

    pub(super) fn active(prefix: &CommittedPrefix) -> Self {
        // The prefix owns the open original handle and its exact byte ceiling.
        Self(PagedSaveSource::Active(prefix.clone()))
    }
}

/// Execute on a save worker. The committed prefix can outlive the viewport.
pub fn execute_paged_save_job(
    job: PagedSaveJob,
    dst: &Path,
) -> Result<SavedCaptureReceipt, String> {
    execute_paged_save(&job.0, dst, None)
}

fn execute_paged_save(
    input: &PagedSaveSource,
    dst: &Path,
    active_scratch: Option<&Path>,
) -> Result<SavedCaptureReceipt, String> {
    use std::io::{Read, Seek, SeekFrom};
    match input {
        PagedSaveSource::Sealed(recording) => {
            let destination = checked_export_path_with_canonical_store(
                dst,
                Some(&recording.directory),
                recording.cache_root.as_deref(),
            )?;
            write_capture_new(&destination, |output| {
                let mut input = recording
                    .file
                    .lock()
                    .map_err(|_| "分页原始录制的文件锁已损坏")?;
                recording.check(&input)?;
                input
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| error.to_string())?;
                let copied = std::io::copy(&mut (&mut *input).take(recording.stamp.len()), output)
                    .map_err(|error| error.to_string())?;
                if copied != recording.stamp.len() {
                    return Err("分页原始录制已更改".into());
                }
                recording.check(&input)
            })
        }
        PagedSaveSource::Active(prefix) => {
            let destination = checked_export_path(dst, active_scratch, None)?;
            if let Ok(temp) = std::env::temp_dir().canonicalize() {
                if let Ok(relative) = destination.strip_prefix(temp) {
                    if relative.iter().next().is_some_and(|component| {
                        component
                            .to_string_lossy()
                            .starts_with(ACTIVE_SCRATCH_PREFIX)
                    }) {
                        return Err("请选择分页缓存目录之外的保存位置".into());
                    }
                }
            }
            write_capture_new(&destination, |output| {
                prefix
                    .copy_original(output)
                    .map_err(|error| error.to_string())
            })
        }
    }
}

enum ExportReader {
    Sealed {
        _owner: Arc<Mutex<LocalHistory>>,
    },
    Active {
        prefix: CommittedPrefix,
        #[cfg(target_os = "macos")]
        _scratch: Arc<Scratch>,
    },
}

pub struct LocalSelectionExportJob {
    history: std::cell::OnceCell<Result<LocalHistory, String>>,
    source: ExportReader,
    store_dir: Option<PathBuf>,
    cache_root: Option<PathBuf>,
    sections: Arc<[Section]>,
    frames: u64,
    scope: Scope,
}

/// A snapshot description only. Constructing it never opens a file or a database.
#[derive(Clone)]
pub(super) enum LocalPagedReaderSpec {
    Active {
        prefix: CommittedPrefix,
        sections: Arc<[Section]>,
        scope: Scope,
        _recording: Option<Arc<ActiveRecording>>,
    },
    Sealed {
        directory: PathBuf,
        sections: Arc<[Section]>,
        frames: u64,
        scope: Scope,
        _owner: Option<Arc<Mutex<LocalHistory>>>,
    },
    Remote(crate::remote::range_view::RemoteIndex, Scope),
}

#[derive(Default)]
struct CachedLocalReader {
    // Field drop order is critical: `history` (open SQLite connection) MUST
    // drop before `previous` (which retains the `ActiveRecording` / `LocalHistory`
    // storage lease) so SQLite always closes before any temp dir is unlinked.
    review: Option<Box<protocol_analyzer_paged_history::review::Cache>>,
    history: Option<LocalHistory>,
    previous: Option<LocalPagedReaderSpec>,
}

/// The borrow confines both the query and the SQLite connection to this job.
pub(super) enum PagedReader<'a> {
    File {
        history: &'a LocalHistory,
        query: Query<'a>,
        through: u64,
        review: &'a mut Option<Box<protocol_analyzer_paged_history::review::Cache>>,
    },
    Remote(&'a crate::remote::range_view::RemoteIndex, &'a Scope),
}

impl CachedLocalReader {
    fn bind(&mut self, spec: LocalPagedReaderSpec) -> Result<PagedReader<'_>, String> {
        use LocalPagedReaderSpec::{Active, Remote, Sealed};
        let reuse = match (&self.previous, &spec) {
            (Some(Active { prefix: old, .. }), Active { prefix, .. }) => {
                old.is_same_recording(prefix)
            }
            (Some(Sealed { sections: old, .. }), Sealed { sections, .. }) => {
                Arc::ptr_eq(old, sections)
            }
            _ => false,
        };
        if !reuse {
            self.review = None;
            self.history = None;
            self.previous = None;
        }
        match &spec {
            Active { prefix, .. } => {
                if let Some(history) = &mut self.history {
                    history
                        .pin_active(prefix.clone())
                        .map_err(|e| e.to_string())?;
                } else {
                    self.history =
                        Some(LocalHistory::open_active(prefix.clone()).map_err(|e| e.to_string())?);
                }
            }
            Sealed { directory, .. } if !reuse => {
                self.history = Some(LocalHistory::open(directory).map_err(|e| e.to_string())?);
            }
            _ => {}
        }
        let (sections, frames, selection) = match &*self.previous.insert(spec) {
            Active {
                prefix,
                sections,
                scope,
                ..
            } => (sections, prefix.frames(), scope),
            Sealed {
                sections,
                frames,
                scope,
                ..
            } => (sections, *frames, scope),
            Remote(index, scope) => return Ok(PagedReader::Remote(index, scope)),
        };
        Ok(PagedReader::File {
            history: self.history.as_ref().ok_or("本机录制未打开")?,
            query: scope(sections, frames, selection)?,
            through: frames,
            review: &mut self.review,
        })
    }
}

impl PagedReader<'_> {
    pub fn tracks(
        self,
        spec: protocol_analyzer_paged_history::lanes::List,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::lanes::Catalog, String> {
        match self {
            Self::Remote(index, scope) => index.lanes(scope, spec, cancel),
            Self::File { history, query, .. } => history
                .lanes(query, spec, cancel)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn review(
        self,
        view: protocol_analyzer_paged_history::review::View,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::review::Page, String> {
        match self {
            Self::Remote(index, scope) => index.review(scope, view, cancel),
            Self::File {
                history,
                query,
                through,
                review,
            } => review
                .get_or_insert_with(Default::default)
                .advance(history, query, through, view, cancel)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn topology(
        self,
        view: &protocol_analyzer_paged_history::topology::View,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::topology::Summary, String> {
        match self {
            Self::Remote(index, scope) => index.topology(scope, view, cancel),
            Self::File { history, query, .. } => history
                .topology(query, view, cancel)
                .map_err(|e| e.to_string()),
        }
    }

    pub fn compare(
        self,
        spec: &protocol_analyzer_paged_history::comparison::Comparison,
        cancel: &AtomicBool,
    ) -> Result<protocol_analyzer_paged_history::comparison::Report, String> {
        match self {
            Self::Remote(index, scope) => index.compare(scope, spec, cancel),
            Self::File { history, query, .. } => history
                .compare(query, spec, cancel)
                .map_err(|e| e.to_string()),
        }
    }
}

type ReadJob = Box<dyn FnOnce(&mut CachedLocalReader) + Send>;

struct QueuedJob {
    cancel: Arc<AtomicBool>,
    run: ReadJob,
}

/// A single replaceable job, with a capacity-one wakeup channel. The worker
/// never holds the slot lock during I/O. Dropping the sender ends the loop.
#[derive(Default)]
pub(super) struct ReaderWorker {
    pending: Arc<Mutex<Option<QueuedJob>>>,
    running_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    wake: Option<mpsc::SyncSender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

pub(super) struct ReaderTicket<T> {
    cancel: Arc<AtomicBool>,
    reply: mpsc::Receiver<Result<T, String>>,
}

impl<T> Drop for ReaderTicket<T> {
    fn drop(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

impl<T> ReaderTicket<T> {
    pub fn poll(&self) -> Option<Result<T, String>> {
        match self.reply.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("后台读取已中断".into())),
        }
    }
}

impl Drop for ReaderWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ReaderWorker {
    pub fn shutdown(&mut self) {
        {
            let mut slot = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(job) = slot.take() {
                job.cancel
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            if let Some(cancel) = self
                .running_cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                cancel.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        drop(self.wake.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    pub fn submit<T: Send + 'static>(
        &mut self,
        name: &'static str,
        ctx: &eframe::egui::Context,
        spec: LocalPagedReaderSpec,
        run: impl FnOnce(PagedReader<'_>, &AtomicBool) -> Result<T, String> + Send + 'static,
    ) -> Result<ReaderTicket<T>, String> {
        use std::sync::atomic::Ordering::Acquire;
        if self.wake.is_none() {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            let pending = self.pending.clone();
            let running_cancel = self.running_cancel.clone();
            let (wake, events) = mpsc::sync_channel(1);
            let handle = std::thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    let mut reader = CachedLocalReader::default();
                    while events.recv().is_ok() {
                        let next = {
                            let mut slot = pending.lock().unwrap_or_else(|e| e.into_inner());
                            let next = slot.take();
                            *running_cancel.lock().unwrap_or_else(|e| e.into_inner()) =
                                next.as_ref().map(|job| Arc::clone(&job.cancel));
                            next
                        };
                        if let Some(job) = next {
                            (job.run)(&mut reader);
                            *running_cancel.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        }
                    }
                })
                .map_err(|e| format!("无法启动后台读取，{e}"))?;
            self.wake = Some(wake);
            self.handle = Some(handle);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let repaint = ctx.clone();
        let (send, reply) = mpsc::sync_channel(1);
        let job: ReadJob = Box::new(move |cache| {
            if stop.load(Acquire) {
                return;
            }
            let bound = cache.bind(spec);
            if stop.load(Acquire) {
                return;
            }
            let result = bound.and_then(|reader| match reader {
                PagedReader::File {
                    history,
                    query,
                    through,
                    review,
                } => match history.interruptible(&stop, || {
                    if stop.load(Acquire) {
                        return Err("视窗查询已取消".into());
                    }
                    Ok(run(
                        PagedReader::File {
                            history,
                            query,
                            through,
                            review,
                        },
                        &stop,
                    ))
                }) {
                    Ok(result) => result,
                    Err(_) if stop.load(Acquire) => Err("视窗查询已取消".into()),
                    Err(err) => Err(err.to_string()),
                },
                remote @ PagedReader::Remote(..) => run(remote, &stop),
            });
            if !stop.load(Acquire) && send.send(result).is_ok() {
                repaint.request_repaint();
            }
        });
        {
            let mut slot = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(previous) = slot.replace(QueuedJob {
                cancel: cancel.clone(),
                run: job,
            }) {
                previous
                    .cancel
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            if let Some(running) = self
                .running_cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                running.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        if let Some(wake) = self.wake.as_ref() {
            if let Err(mpsc::TrySendError::Disconnected(_)) = wake.try_send(()) {
                self.wake = None;
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
                return Err("后台读取已中断".into());
            }
        } else {
            return Err("后台读取已中断".into());
        }
        Ok(ReaderTicket { cancel, reply })
    }
}

/// An independent history reader pinned to the scope specified at creation.
#[allow(dead_code, reason = "Wave 2 report integration")]
pub(super) enum LocalPagedReportHandle{
    File(LocalSelectionExportJob),
    Remote(crate::remote::range_view::RemoteIndex,Scope)
}

impl LocalPagedReportHandle {
    pub fn count(&self)->Result<u64,String>{
        match self{
            Self::File(job)=>job.count(),
            Self::Remote(index,scope)=>index.export_count(scope),
        }
    }

    pub fn export(self,destination:&Path,expected:u64)->Result<u64,String>{
        let (index,scope)=match self{
            Self::File(job)=>return job.write_expected(destination,Some(expected)),
            Self::Remote(index,scope)=>(index,scope),
        };
        let root=default_cache_root();
        let path=checked_export_path(destination,None,root.as_deref())?;
        let mut exported=0;
        crate::source::publish_capture_new(&path,|staging|{
            let output=fs::OpenOptions::new().write(true).create_new(true)
                .open(staging).map_err(|e|e.to_string())?;
            let mut output=std::io::BufWriter::new(output);
            exported=index.export(&scope,expected,&mut output)?;
            if exported!=expected{return Err("实际导出的报文数量与选区不符".into())}
            crate::source::sync_capture_writer(&mut output)
        })?;
        Ok(exported)
    }

    /// Run on the report thread. Live appends cannot extend the committed prefix.
    #[allow(dead_code, reason = "Wave 2 report integration")]
    pub fn query_analytics(self) -> Result<PagedAnalytics, String> {
        let job=match self{
            Self::Remote(index,scope)=>return index.analytics(&scope),
            Self::File(job)=>job,
        };
        let query = scope(&job.sections, job.frames, &job.scope)?;
        query_analytics(job.reader()?, query, || false)
    }
}

impl LocalSelectionExportJob {
    // Selection dialogs and comparison/report setup only pin metadata.
    // Open on the consuming worker, then share that connection across count
    // and export even if the foreground viewport has since been closed.
    fn reader(&self) -> Result<&LocalHistory, String> {
        self.history
            .get_or_init(|| {
                match &self.source {
                    ExportReader::Active { prefix, .. } => {
                        LocalHistory::open_active(prefix.clone())
                    }
                    ExportReader::Sealed { .. } => {
                        LocalHistory::open(self.store_dir.as_deref().ok_or("本机原始录制已关闭")?)
                    }
                }
                .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn count(&self) -> Result<u64, String> {
        let query = scope(&self.sections, self.frames, &self.scope)?;
        self.reader()?
            .count_matching(query)
            .map_err(|error| error.to_string())
    }

    pub fn write_new(self, destination: &Path) -> Result<u64, String> {
        self.write_expected(destination, None)
    }
    fn write_expected(self, destination: &Path, expected: Option<u64>) -> Result<u64, String> {
        let query = scope(&self.sections, self.frames, &self.scope)?;
        let destination = checked_export_path(
            destination,
            self.store_dir.as_deref(),
            self.cache_root.as_deref(),
        )?;
        let mut exported = 0u64;
        crate::source::publish_capture_new(&destination, |temporary| {
            use std::io::BufWriter;
            let output = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(temporary)
                .map_err(|error| error.to_string())?;
            let mut output = BufWriter::new(output);
            exported = self
                .reader()?
                .export_matching_pcapng(query, &mut output)
                .map_err(|error| error.to_string())?;
            if expected.is_some_and(|n| n != exported) {
                return Err("实际导出的报文数量与选区不符".into());
            }
            crate::source::sync_capture_writer(&mut output)
        })?;
        Ok(exported)
    }
}

fn checked_export_path(
    destination: &Path,
    store_dir: Option<&Path>,
    cache_root: Option<&Path>,
) -> Result<PathBuf, String> {
    let store_dir = store_dir
        .map(Path::canonicalize)
        .transpose()
        .map_err(|error| format!("无法确认录制缓存目录：{error}"))?;
    checked_export_path_with_canonical_store(destination, store_dir.as_deref(), cache_root)
}

fn checked_export_path_with_canonical_store(
    destination: &Path,
    store_dir: Option<&Path>,
    cache_root: Option<&Path>,
) -> Result<PathBuf, String> {
    let name = destination.file_name().ok_or("请选择录制保存文件名")?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|error| format!("无法确认录制保存位置：{error}"))?;
    if let Some(store) = store_dir {
        if parent.starts_with(store) {
            return Err("请选择分页缓存目录之外的保存位置".into());
        }
        // Reject sibling slots under `<cache_root>/slots/<slot>` even if cache_root was omitted.
        if let Some(slots_dir) = store
            .parent()
            .filter(|dir| dir.file_name() == Some(OsStr::new("slots")))
        {
            let managed_root = slots_dir.parent().unwrap_or(slots_dir);
            if parent.starts_with(managed_root) {
                return Err("请选择分页缓存目录之外的保存位置".into());
            }
        }
    }
    if let Some(root) = cache_root {
        if let Ok(canonical_root) = root.canonicalize() {
            if parent.starts_with(&canonical_root) {
                return Err("请选择分页缓存目录之外的保存位置".into());
            }
        }
    }
    if let Some(default_root) = default_cache_root() {
        if let Ok(canonical_default) = default_root.canonicalize() {
            if parent.starts_with(&canonical_default) {
                return Err("请选择分页缓存目录之外的保存位置".into());
            }
        }
    }
    Ok(parent.join(name))
}

/// Retains the one recorder-owned file and its disposable index directory.
#[cfg(target_os = "macos")]
pub struct ActiveRecording {
    _hold: Option<crate::source::managed_lease::ManagedRecordLease>,
    scratch: Arc<Scratch>,
    pub wire:[AtomicU64;3],
    pub(crate) telemetry: Arc<crate::live_telemetry::LiveTelemetry>,
    _original: Option<Arc<crate::platform::pktap::Recording>>,
    pub source: SourceId,
    pub metadata: protocol_analyzer_core::SourceMetadata,
}

#[cfg(not(target_os = "macos"))]
pub struct ActiveRecording {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub source: SourceId,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub metadata: protocol_analyzer_core::SourceMetadata,
}

#[derive(Clone)]
pub struct ActiveWindow {
    pub prefix: CommittedPrefix,
    pub sections: Arc<[Section]>,
    pub tail_rows: Arc<[crate::live_tail::LiveTailRow]>,
}

impl ActiveWindow {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn new(prefix: CommittedPrefix) -> Result<Self, String> {
        let sections = prefix
            .sections()
            .iter()
            .map(|section| {
                Ok(Section {
                    id: section.section,
                    frames: section.frames,
                    bounds: TimeBounds::new(section.first_ns, section.last_ns)?,
                    sealed_original: None,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            prefix,
            sections: sections.into(),
            tail_rows: Arc::default(),
        })
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn with_tail_rows(mut self, rows: Arc<[crate::live_tail::LiveTailRow]>) -> Self {
        self.tail_rows = rows;
        self
    }
}

impl ActiveRecording {
    #[cfg(target_os="macos")]
    pub(crate) fn measure(frames:&[protocol_analyzer_core::ObservedFrame])->[u64;3]{
        use protocol_analyzer_core::PacketDirection::*;
        let mut counters=[0u64;3];
        for frame in frames{
            let channel=match frame.direction{Some(Inbound)=>0, Some(Outbound)=>1,None=>2};
            counters[channel]+=u64::from(frame.observation.original_len);
        }
        counters
    }
    #[cfg(target_os="macos")]
    pub(crate) fn account(&self,counters:[u64;3]){
        for (counter,bytes) in self.wire.iter().zip(counters){counter.fetch_add(bytes,Ordering::Relaxed);}
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn observe_batch(&self, frames: &[protocol_analyzer_core::ObservedFrame]) {
        self.telemetry.observe_batch(frames);
    }

    #[cfg(target_os = "macos")]
    fn hold_recording(path:&Path)->Result<Option<crate::source::managed_lease::ManagedRecordLease>,String>{
        use crate::recording_staging::ReservedCapture;
        let dir=path.parent().ok_or("录制目录缺失")?;
        crate::source::managed_lease::shared_managed_directory(dir, |folder,_|{
            if folder.join(crate::recording_library::RECORD_MARKER).try_exists()?{
                ReservedCapture::validate_sealed_directory(folder)
            } else {
                ReservedCapture::open_active(folder).map(|_|())
            }
        }).map_err(|e|format!("无法锁定当前录制。{e}"))
    }

    #[cfg(target_os="macos")]
    pub(crate) fn prepare(
        original: Arc<crate::platform::pktap::Recording>,
        writer: fs::File,
        source: SourceId,
        metadata: protocol_analyzer_core::SourceMetadata,
    ) -> Result<
        (
            Arc<Self>,
            protocol_analyzer_paged_history::active::ActiveIndex,
        ),
        String,
    > {
        let scratch = Arc::new(Scratch::create().map_err(|error| error.to_string())?);
        let reader = fs::File::open(&original.path).map_err(|error| error.to_string())?;
        let index = protocol_analyzer_paged_history::active::ActiveIndex::start(
            &scratch.directory(),
            reader,
            writer,
        )
        .map_err(|error| error.to_string())?;
        Ok((
            Arc::new(Self {
                scratch,
                wire:Default::default(),
                telemetry: Arc::new(crate::live_telemetry::LiveTelemetry::new()),
                _hold:Self::hold_recording(&original.path)?,
                _original: Some(original),
                source,
                metadata,
            }),
            index,
        ))
    }

    #[cfg(target_os="macos")]
    pub(crate) fn location(&self)->Result<crate::resident::Location,String>{
        let original=self._original.as_ref().ok_or("录制文件句柄不可用")?.path.clone();
        let file=fs::symlink_metadata(&original).map_err(|e|e.to_string())?;
        Ok(crate::resident::Location{
            scratch:self.scratch.root.clone(), original,
            dir_id:self.scratch.identity,file_id:(file.dev(),file.ino()),
        })
    }

    #[cfg(target_os="macos")]
    pub(crate) fn rejoin(location:&crate::resident::Location,source:SourceId)->Result<(
        Arc<Self>,protocol_analyzer_paged_history::active::PrefixReader
    ),String>{
        use std::os::unix::fs::OpenOptionsExt;
        let root=&location.scratch;
        let raw=&location.original;
        let temp=std::env::temp_dir();
        let private=|p:&Path|->bool{
            fs::symlink_metadata(p).is_ok_and(|m|m.is_dir() && m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o077==0)
        };
        let dir=raw.parent().ok_or("无效的原始录制位置")?;
        let temporary=dir.parent()==Some(temp.as_path())&&dir.file_name().is_some_and(|s|s.to_string_lossy().starts_with("protocol-analyzer-pktap-"));
        let hold=Self::hold_recording(raw)?;
        if root.parent()!=Some(temp.as_path()) || (!temporary && hold.is_none())
            || !root.file_name().is_some_and(|s|s.to_string_lossy().starts_with(ACTIVE_SCRATCH_PREFIX))
            || raw.file_name()!=Some(OsStr::new("capture.pcapng"))
            || !private(root)||!private(dir)
            || !fs::symlink_metadata(root).is_ok_and(|m|(m.dev(),m.ino())==location.dir_id){
            return Err("不能确认本次录制目录，未连接。".into())
        }
        for part in [root.join("active"),root.join("active/history")]{
            if !fs::symlink_metadata(part).is_ok_and(|m|m.is_dir() && m.uid()==unsafe{libc::geteuid()}){return Err("录制索引目录已更换".into())}
        }
        let file=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK)
            .open(raw).map_err(|e|e.to_string())?;
        let m=file.metadata().map_err(|e|e.to_string())?;
        if !m.is_file() || m.mode()&0o077!=0 || m.uid()!=unsafe{libc::geteuid()} || (m.dev(),m.ino())!=location.file_id{
            return Err("原始录制身份已更换".into())
        }
        // Only the owner process is allowed to retire these files.
        let scratch=Arc::new(Scratch{root:root.clone(),identity:location.dir_id,removed:Mutex::new(true)});
        let reader=protocol_analyzer_paged_history::active::PrefixReader::attach(&scratch.directory(),file).map_err(|e|e.to_string())?;
        let metadata=protocol_analyzer_core::SourceMetadata{
            backend:"Apple PKTAP / tcpdump".into(),interface:Some(source.interface.clone()),clock:None
        };
        Ok((
            Arc::new(Self {
                scratch,
                wire: Default::default(),
                telemetry: Arc::new(crate::live_telemetry::LiveTelemetry::new()),
                _hold: hold,
                _original: None,
                source,
                metadata,
            }),
            reader,
        ))
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn prepare_for_test(
        path: &Path,
        writer: fs::File,
        source: SourceId,
        metadata: protocol_analyzer_core::SourceMetadata,
    ) -> Result<
        (
            Arc<Self>,
            protocol_analyzer_paged_history::active::ActiveIndex,
        ),
        String,
    > {
        let scratch = Arc::new(Scratch::create().map_err(|error| error.to_string())?);
        let reader = fs::File::open(path).map_err(|error| error.to_string())?;
        let index = protocol_analyzer_paged_history::active::ActiveIndex::start(
            &scratch.directory(),
            reader,
            writer,
        )
        .map_err(|error| error.to_string())?;
        Ok((
            Arc::new(Self {
                scratch,
                wire:Default::default(),
                telemetry: Arc::new(crate::live_telemetry::LiveTelemetry::new()),
                _hold:None,
                _original: None,
                source,
                metadata,
            }),
            index,
        ))
    }

    #[cfg(any(test,target_os="macos"))]
    pub fn save_prefix(&self, prefix: &CommittedPrefix, destination: &Path) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        let scratch = Some(self.scratch.root.as_path());
        #[cfg(not(target_os = "macos"))]
        let scratch = None;
        execute_paged_save(&PagedSaveJob::active(prefix).0, destination, scratch).map(|_| ())
    }

    pub fn prepare_selection_export(
        &self,
        window: &ActiveWindow,
        selection: Scope,
    ) -> Result<LocalSelectionExportJob, String> {
        let frames = window.prefix.frames();
        let _ = scope(&window.sections, frames, &selection)?;
        #[cfg(target_os = "macos")]
        let store_dir = Some(self.scratch.root.clone());
        #[cfg(not(target_os = "macos"))]
        let store_dir = None;
        Ok(LocalSelectionExportJob {
            history: Default::default(),
            source: ExportReader::Active {
                prefix: window.prefix.clone(),
                #[cfg(target_os = "macos")]
                _scratch: self.scratch.clone(),
            },
            store_dir,
            cache_root: None,
            sections: Arc::clone(&window.sections),
            frames,
            scope: selection,
        })
    }
}

pub(crate) fn row(row: ListRow) -> Result<Row, String> {
    Ok(Row {
        packet_id: u64::try_from(row.id).map_err(|error| error.to_string())?.checked_add(1).ok_or("无效帧号")?,
        time_ns: u64::try_from(row.timestamp_ns.ok_or("报文时间未知")?)
            .map_err(|error| error.to_string())?,
        linktype: row.linktype,
        captured_len: u32::try_from(row.captured_len).map_err(|error| error.to_string())?,
        original_len: row.original_len,
        protocol: row.protocol,
        summary: row.summary,
        source_mac: row.source_mac,
        destination_mac: row.destination_mac,
        source_ip: row.source_ip,
        destination_ip: row.destination_ip,
        source_port: row.source_port,
        destination_port: row.destination_port,
        local_section: Some(row.section),
    })
}

fn map_side(direction: AddressDirection) -> Side {
    match direction {
        AddressDirection::Source => Side::Source,
        AddressDirection::Destination => Side::Destination,
        AddressDirection::Either => Side::Either,
    }
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// Translate the desktop `PacketFilterSet` into an exact SQLite `QueryExpr`.
/// Independent groups are ANDed; each group is an OR of rows; each row is ANDed.
/// Unsupported predicates fail closed with an honest Chinese error message.
pub fn filter(set: &PacketFilterSet, current_section: Option<u32>) -> Result<Filter, String> {
    fn join(mut terms: Vec<QueryExpr>, group: fn(Vec<QueryExpr>) -> QueryExpr) -> QueryExpr {
        if terms.len() == 1 {
            terms.pop().expect("single term")
        } else {
            group(terms)
        }
    }

    if set.is_empty() {
        return Ok(Filter::default());
    }
    let mut groups = Vec::new();
    let mut conditions = 0;
    for group in set.groups() {
        let mut rows = Vec::with_capacity(group.len());
        for row in group {
            let mut terms = Vec::with_capacity(row.len());
            for condition in row {
                conditions += 1;
                if conditions > 64 {
                    return Err("本机分页筛选最多支持 64 条条件".into());
                }
                let term = match condition.predicate {
                    FilterPredicate::Protocol(label) => {
                        let trimmed = label.trim();
                        if trimmed.is_empty()
                            || trimmed.len() > 64
                            || !trimmed.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
                        {
                            return Err("协议筛选名称无效".into());
                        }
                        QueryExpr::Protocol(trimmed.to_owned())
                    }
                    FilterPredicate::Address { direction, matcher } => {
                        let side = map_side(direction);
                        match matcher {
                            AddressMatcher::Exact(address) => {
                                let bytes = match address {
                                    Address::Mac(bytes) => bytes.to_vec(),
                                    Address::Ip(ip) => ip_bytes(ip),
                                };
                                QueryExpr::Address {
                                    address: bytes,
                                    side,
                                }
                            }
                            AddressMatcher::Cidr { network, prefix } => {
                                let (low, high) = cidr_bounds(network, prefix)
                                    .ok_or_else(|| "网段前缀长度无效".to_owned())?;
                                QueryExpr::AddressRange {
                                    low: ip_bytes(low),
                                    high: ip_bytes(high),
                                    side,
                                }
                            }
                        }
                    }
                    FilterPredicate::Port { direction, range } => QueryExpr::Port {
                        port_start: *range.start(),
                        port_end: *range.end(),
                        side: map_side(direction),
                    },
                    FilterPredicate::CapturedLength(range) => QueryExpr::CapturedLen {
                        min: *range.start(),
                        max: *range.end(),
                    },
                    FilterPredicate::LinkType(lt) => QueryExpr::LinkType(lt),
                    FilterPredicate::Interface { section, interface } => {
                        if current_section.is_some_and(|active| active != section) {
                            return Err("接口筛选所属录制段与当前段不一致".into());
                        }
                        QueryExpr::Interface(interface)
                    }
                    FilterPredicate::Truncated(truncated) => QueryExpr::Truncated(truncated),
                    FilterPredicate::ProcessId(pid) => QueryExpr::ProcessId(pid),
                    FilterPredicate::ProcessName(name) => {
                        let trimmed = name.trim();
                        if trimmed.is_empty() || trimmed.len() > 256 {
                            return Err("进程名筛选条件无效".into());
                        }
                        QueryExpr::ProcessName(name)
                    }
                    FilterPredicate::Direction(direction) => QueryExpr::Direction(direction),
                    FilterPredicate::Icmpv4(kind) => QueryExpr::IcmpV4(kind.type_number()),
                    FilterPredicate::TextContains(value) => match TopologyExclusion::read(&value) {
                        Some(TopologyExclusion::Process(name)) => QueryExpr::DisplayProcess(name.map(str::to_owned)),
                        Some(TopologyExclusion::Host(host)) => QueryExpr::DisplayHost(ip_bytes(host)),
                        Some(TopologyExclusion::Pair(a,b)) => {
                            let address=|ip,direction| QueryExpr::Address{address:ip_bytes(ip),side:map_side(direction)};
                            let way=|from,to| QueryExpr::All(vec![
                                address(from,AddressDirection::Source),
                                address(to,AddressDirection::Destination),
                            ]);
                            QueryExpr::Any(vec![way(a,b),way(b,a)])
                        }
                        None if DecodedField::read(&value).is_some() => return Err("此字段需要逐帧解码，无法使用快速索引".into()),
                        None => QueryExpr::Text(value),
                    },
                    FilterPredicate::Projected(group) => QueryExpr::Group(group),
                    FilterPredicate::TransportFlow(key) => QueryExpr::Flow(key),
                    FilterPredicate::Application(key) => QueryExpr::Application {
                        effective: key.as_ref().is_some_and(|k| k.effective),
                        identity: key.map(|k| protocol_analyzer_core::pktap::ProcessIdentity { pid:k.pid, name:k.name }),
                    },
                    FilterPredicate::Unknown(field) => QueryExpr::Missing(match field {
                        UnknownField::Protocol => Fact::Protocol,
                        UnknownField::Icmpv4 => Fact::IcmpV4,
                        UnknownField::Address {direction,kind} => Fact::Address {side:map_side(direction),mac:kind==AddressKind::Mac},
                        UnknownField::Port(direction) => Fact::Port(map_side(direction)),
                        UnknownField::ProcessName => Fact::ProcessName,
                        UnknownField::ProcessId => Fact::ProcessId,
                        UnknownField::Direction => Fact::Direction,
                    }),
                };
                let expr = match condition.relation {
                    FilterRelation::Is => term,
                    FilterRelation::IsNot => QueryExpr::IsNot(Box::new(term)),
                };
                terms.push(expr);
            }
            if !terms.is_empty() {
                rows.push(join(terms, QueryExpr::All));
            }
        }
        if !rows.is_empty() {
            groups.push(join(rows, QueryExpr::Any));
        }
    }
    if groups.is_empty() {
        return Ok(Filter::default());
    }
    Ok(Filter {
        local_expression: Some(Arc::new(join(groups, QueryExpr::All))),
        ..Default::default()
    })
}

fn scope<'a>(sections: &[Section], frames: u64, scope: &'a Scope) -> Result<Query<'a>, String> {
    let section = sections
        .iter()
        .find(|section| Some(section.id) == scope.local_section)
        .ok_or("视窗不属于当前本机录制段")?;
    let (start, end) = section.bounds.absolute();
    if scope.through_id != frames
        || scope.start_ns < start
        || scope.end_ns > end
        || scope.start_ns >= scope.end_ns
    {
        return Err("视窗不属于当前本机录制段".into());
    }
    if scope.filter.has_endpoint_fields() {
        return Err("本机分页当前不支持该地址筛选".into());
    }
    let filter = match scope.filter.local_expression.as_deref() {
        Some(expression) => Predicate::Expression(expression),
        None => Predicate::Protocol(scope.filter.protocol.as_deref()),
    };
    Ok(Query {
        section: section.id,
        from: scope.start_ns,
        to: scope.end_ns,
        filter,
    })
}

fn query_analytics(
    history: &LocalHistory,
    query: Query<'_>,
    cancelled: impl Fn() -> bool,
) -> Result<PagedAnalytics, String> {
    let processes = history
        .process_summary(query, 64)
        .map_err(|error| error.to_string())?;
    if cancelled() {
        return Err("视窗查询已取消".into());
    }
    let endpoints = history
        .top_endpoints(query, 64)
        .map_err(|error| error.to_string())?;
    if cancelled() {
        return Err("视窗查询已取消".into());
    }
    let ports = history
        .top_ports(query, 32)
        .map_err(|error| error.to_string())?;
    if cancelled() {
        return Err("视窗查询已取消".into());
    }
    let diagnostics = history
        .diagnostics_summary(query, 256)
        .map_err(|error| error.to_string())?;
    Ok(PagedAnalytics {
        processes,
        endpoints,
        ports,
        diagnostics,
    })
}

/// An inclusive timestamp window projected from the timeline content click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LocalNearest {
    pub target_ns: i128,
    pub min_ns: i128,
    pub max_ns: i128,
}

/// Drive the existing local step worker with a frozen scope. The backward walk
/// returns the last arrival at a timestamp, requiring one exact forward seek
/// when that timestamp wins.
#[derive(Clone, Copy)]
pub(super) enum NearestStep {
    Successor(i128),
    Predecessor(i128, Option<ReplayPoint>),
    FirstArrival(i128),
}

impl NearestStep {
    pub fn request(self, scope: &Scope) -> Request {
        let (playhead_ns, forward) = match self {
            Self::Successor(target) | Self::FirstArrival(target) => (target, true),
            Self::Predecessor(target, _) => (target, false),
        };
        let mut scope = scope.clone();
        if matches!(self, Self::FirstArrival(_)) {
            scope.start_ns = playhead_ns;
            scope.end_ns = playhead_ns + 1;
        }
        Request::LocalStep {
            scope,
            playhead_ns,
            cursor: None,
            forward,
        }
    }

    pub fn accept(
        self,
        frame: Option<ReplayPoint>,
    ) -> std::ops::ControlFlow<Option<ReplayPoint>, Self> {
        use std::ops::ControlFlow::{Break, Continue};
        match self {
            Self::Successor(target) => Continue(Self::Predecessor(target, frame)),
            Self::Predecessor(target, successor) => {
                let first = successor.filter(|point| point.time_ns == target);
                if first.is_some() {
                    return Break(first);
                }
                let rank = |point: ReplayPoint| {
                    (
                        point.time_ns.abs_diff(target),
                        point.time_ns,
                        point.packet_id,
                    )
                };
                match frame {
                    Some(prior) if successor.is_none_or(|next| rank(prior) < rank(next)) => {
                        Continue(Self::FirstArrival(prior.time_ns))
                    }
                    _ => Break(successor),
                }
            }
            Self::FirstArrival(_) => Break(frame),
        }
    }
}

fn execute_interruptible(
    source: &LocalHistory,
    sections: &[Section],
    frames: u64,
    request: &Request,
    cancel_flag: &AtomicBool,
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<Data, Failure> {
    let is_cancelled = || cancel_flag.load(Ordering::Acquire) || cancelled();
    if is_cancelled() {
        return Err(Failure::Failed("视窗查询已取消".into()));
    }
    source
        .interruptible(cancel_flag, || {
            if is_cancelled() {
                return Err("query cancelled".into());
            }
            match request {
                Request::ProtocolBuckets {
                    scope: query,
                    width_ns,
                    after_id: None,
                } => {
                    let buckets = source.protocol_buckets(
                        scope(sections, frames, query)?,
                        *width_ns,
                        &is_cancelled,
                    )?;
                    Ok(Data::ProtocolBuckets(ProtocolBucketPage {
                        buckets: buckets
                            .into_iter()
                            .map(|bin| ProtocolBucket {
                                start_ns: bin.start_ns,
                                count: bin.counts.values().sum(),
                                protocols: bin.counts,
                                wire_bytes: Some(bin.wire_bytes),
                            })
                            .collect(),
                        next_after_id: None,
                        snapshot: query.through_id,
                    }))
                }
                Request::Rows {
                    scope: query,
                    before_id,
                    limit,
                } if *limit >= 64 => {
                    let page = source.packets(scope(sections, frames, query)?, *before_id)?;
                    Ok(Data::Rows(Rows {
                        rows: page.rows.into_iter().map(row).collect::<Result<_, _>>()?,
                        next_before_id: page.next_before,
                        snapshot: query.through_id,
                    }))
                }
                Request::LocalAdjacent { scope: query, edge } => {
                    let page = source.adjacent_packets(scope(sections, frames, query)?, *edge)?;
                    Ok(Data::LocalAdjacent {
                        rows: page.rows.into_iter().map(row).collect::<Result<_, _>>()?,
                        more: page.more,
                        snapshot: query.through_id,
                    })
                }
                Request::LocalCount {
                    scope: query,
                    through,
                } => {
                    let q = scope(sections, frames, query)?;
                    let count = match through {
                        None => source.count_matching(q),
                        Some(point) => source.count(q, Some((point.time_ns, point.packet_id))),
                    }?;
                    Ok(Data::LocalCount {
                        count,
                        snapshot: frames,
                    })
                }
                Request::LocalProtocolFacets { scope: query } => {
                    let facets = source.protocol_facets(scope(sections, frames, query)?)?;
                    Ok(Data::LocalProtocolFacets {
                        facets,
                        snapshot: frames,
                    })
                }
                Request::LocalAnalytics { scope: query } => Ok(Data::LocalAnalytics {
                    analytics: query_analytics(
                        source,
                        scope(sections, frames, query)?,
                        &is_cancelled,
                    )?,
                    snapshot: frames,
                }),
                Request::LocalFlow {
                    through_id,
                    packet_id,
                } if *through_id == frames => {
                    let rows = source.flow_neighbors(*packet_id, 128)?;
                    Ok(Data::LocalFlow {
                        packet_id: *packet_id,
                        rows: rows.into_iter().map(row).collect::<Result<_, _>>()?,
                        snapshot: frames,
                    })
                }
                Request::LocalStep {
                    scope: query,
                    playhead_ns,
                    cursor,
                    forward,
                } => {
                    let anchor = cursor.map(|point| (point.time_ns, point.packet_id));
                    let frame = source.step(
                        scope(sections, frames, query)?,
                        *playhead_ns,
                        anchor,
                        *forward,
                    )?;
                    Ok(Data::LocalStep {
                        frame: frame.map(|(time_ns, packet_id)| ReplayPoint {
                            time_ns,
                            packet_id,
                        }),
                        snapshot: query.through_id,
                    })
                }
                Request::ReplayRows {
                    scope: query,
                    through,
                } => {
                    let through = through.map(|point| (point.time_ns, point.packet_id));
                    let rows = source.replay_packets(scope(sections, frames, query)?, through)?;
                    Ok(Data::Rows(Rows {
                        rows: rows.into_iter().map(row).collect::<Result<_, _>>()?,
                        next_before_id: None,
                        snapshot: query.through_id,
                    }))
                }
                Request::Detail {
                    through_id,
                    packet_id,
                } if *through_id == frames => {
                    let detail = source.detail(*packet_id)?;
                    let packet = detail.packet;
                    let row = row(ListRow::from_packet(&packet))?;
                    #[cfg(test)]
                    let fields = packet
                        .fields
                        .iter()
                        .take(128)
                        .map(|field| Field {
                            name: field.name.clone(),
                            offset: field.offset,
                            len: field.len,
                        })
                        .collect();
                    Ok(Data::Detail(Detail {
                        row,
                        raw: packet.data,
                        #[cfg(test)]
                        fields,
                        #[cfg(test)]
                        truncated_fields: packet.fields.len() > 128,
                        local_attribution: detail.attribution,
                        local_direction: detail.direction,
                        local_clock: Some(LocalClock {
                            section: packet.section,
                            interface: packet.interface_id,
                            ticks: packet.timestamp_ticks,
                            ticks_per_second: packet.ticks_per_second,
                            offset_seconds: packet.timestamp_offset_seconds,
                        }),
                    }))
                }
                _ => Err("此本机视窗请求超出支持范围".into()),
            }
        })
        .map_err(|error| {
            if is_cancelled() {
                Failure::Failed("视窗查询已取消".into())
            } else {
                Failure::Failed(error.to_string())
            }
        })
}

pub fn execute_with_cancel(
    source: &LocalHistory,
    sections: &[Section],
    frames: u64,
    request: &Request,
    cancel_flag: &AtomicBool,
    cancelled: impl Fn() -> bool + Sync,
) -> Result<Data, Failure> {
    execute_interruptible(source, sections, frames, request, cancel_flag, &cancelled)
}

#[allow(dead_code)]
pub fn execute(
    source: &LocalHistory,
    sections: &[Section],
    frames: u64,
    request: &Request,
    cancelled: impl Fn() -> bool + Sync,
) -> Result<Data, Failure> {
    if cancelled() {
        return Err(Failure::Failed("视窗查询已取消".into()));
    }
    let cancel_flag = AtomicBool::new(false);
    execute_interruptible(source, sections, frames, request, &cancel_flag, &cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::packet_filter::{FilterCondition, FilterMode};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn selection_pins_scratch_without_opening_sqlite_on_the_caller() {
        let root = crate::source::background_save_tests::TestDirectory::new();
        let input = root.0.join("delayed-reader.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let record = Recording::open_cached(&input, None).unwrap();
        let scratch = record.directory.clone();
        let section = &record.sections[0];
        let frames = section.frames;
        let (start_ns, end_ns) = section.bounds.absolute();
        let job = record
            .prepare_selection_export(Scope {
                local_section: Some(section.id),
                through_id: record.frames,
                start_ns,
                end_ns,
                filter: Filter::default(),
            })
            .unwrap();
        assert!(job.history.get().is_none());
        let mut viewport = crate::remote::range_view::RangeView::local(record).unwrap();
        viewport.join_local_worker();
        drop(viewport);
        assert!(scratch.is_dir());
        std::thread::spawn(move || {
            assert_eq!(job.count().unwrap(), frames);
            assert!(job.history.get().is_some());
            assert_eq!(job.count().unwrap(), frames);
        })
        .join()
        .unwrap();
        assert!(!scratch.exists());
    }

    #[test]
    fn resident_reader_replaces_pending_work_and_reuses_its_thread() {
        use std::time::Duration;
        let root = crate::source::background_save_tests::TestDirectory::new();
        let input = root.0.join("reader.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let record = Recording::open_cached(&input, None).unwrap();
        let section = &record.sections[0];
        let (start_ns, end_ns) = section.bounds.absolute();
        let spec = LocalPagedReaderSpec::Sealed {
            directory: record.directory.clone(),
            sections: record.sections.clone(),
            frames: record.frames,
            scope: Scope {
                local_section: Some(section.id),
                through_id: record.frames,
                start_ns,
                end_ns,
                filter: Filter::default(),
            },
            _owner: Some(record.history.clone()),
        };
        let ctx = eframe::egui::Context::default();
        let mut worker = ReaderWorker::default();
        let (started, start) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let timeout = Duration::from_secs(5);
        let first = worker
            .submit("reader-test", &ctx, spec.clone(), move |_, stop| {
                started.send(std::thread::current().id()).unwrap();
                resume.recv_timeout(timeout).unwrap();
                assert!(stop.load(Ordering::Acquire));
                Ok(())
            })
            .unwrap();
        let id = start.recv_timeout(timeout).unwrap();
        assert_ne!(id, std::thread::current().id());
        drop(first);
        let skipped = worker
            .submit("reader-test", &ctx, spec.clone(), |_, _| Ok(1))
            .unwrap();
        let last = worker
            .submit("reader-test", &ctx, spec, |reader, _| {
                let PagedReader::File { history, query, .. } = reader else {
                    unreachable!()
                };
                Ok((
                    std::thread::current().id(),
                    history.count_matching(query).unwrap(),
                ))
            })
            .unwrap();
        assert!(matches!(
            skipped.reply.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        release.send(()).unwrap();
        let (last_id, count) = last.reply.recv_timeout(timeout).unwrap().unwrap();
        assert_eq!(id, last_id);
        assert_eq!(count, section.frames);
    }

    #[test]
    fn cached_reader_repins_the_exact_active_prefix_without_reopening() {
        use protocol_analyzer_core::FileCaptureStream;
        use protocol_analyzer_paged_history::active::ActiveIndex;
        let root = crate::source::background_save_tests::TestDirectory::new();
        let path = root.0.join("active.pcapng");
        let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        fs::write(&path, bytes).unwrap();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let writer = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let mut index = ActiveIndex::start(
            &root.0.join("index"),
            fs::File::open(&path).unwrap(),
            writer,
        )
        .unwrap();
        let mut publish = || {
            let prefix = index
                .commit(vec![stream.next_frame().unwrap().unwrap()])
                .unwrap();
            let window = ActiveWindow::new(prefix).unwrap();
            let first = &window.sections[0];
            let (start_ns, end_ns) = first.bounds.absolute();
            LocalPagedReaderSpec::Active {
                scope: Scope {
                    local_section: Some(first.id),
                    through_id: window.prefix.frames(),
                    start_ns,
                    end_ns,
                    filter: Filter::default(),
                },
                prefix: window.prefix,
                sections: window.sections,
                _recording: None,
            }
        };
        let mut cache = CachedLocalReader::default();
        let first = publish();
        let read = |cache: &mut CachedLocalReader, spec| {
            let PagedReader::File { history, query, .. } = cache.bind(spec).unwrap() else {
                unreachable!()
            };
            history.count_matching(query).unwrap()
        };
        assert_eq!(read(&mut cache, first.clone()), 1);
        cache.review = Some(Box::default());
        let second = publish();
        assert_eq!(read(&mut cache, second), 2);
        assert!(cache.review.is_some());
        assert_eq!(read(&mut cache, first), 1);
    }

    #[test]
    fn sealed_background_save_rejects_a_destination_inside_the_store() {
        let root = crate::source::background_save_tests::TestDirectory::new();
        let input = root.0.join("original.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let recording = Recording::open_cached(&input, None).unwrap();
        let destination = recording.directory.join("saved.pcap");
        let job = PagedSaveJob::sealed(&recording.sections).unwrap();
        let error = std::thread::spawn(move || execute_paged_save_job(job, &destination))
            .join()
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error, "请选择分页缓存目录之外的保存位置");
        assert!(!recording.directory.join("saved.pcap").exists());
    }

    #[test]
    fn active_background_save_keeps_the_open_recording_after_index_drop() {
        use protocol_analyzer_core::FileCaptureStream;
        use protocol_analyzer_paged_history::active::ActiveIndex;

        let root = crate::source::background_save_tests::TestDirectory::new();
        let original = root.0.join("active.pcapng");
        let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        fs::write(&original, bytes).unwrap();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let writer = fs::OpenOptions::new().write(true).open(&original).unwrap();
        let mut index = ActiveIndex::start(
            &root.0.join("index"),
            fs::File::open(&original).unwrap(),
            writer,
        )
        .unwrap();
        let prefix = index
            .commit(vec![stream.next_frame().unwrap().unwrap()])
            .unwrap();
        let length = prefix.bytes() as usize;
        let job = PagedSaveJob::active(&prefix);
        drop(prefix);
        drop(index);
        #[cfg(unix)]
        fs::remove_file(original).unwrap();

        let destination = root.0.join("saved.pcapng");
        std::thread::spawn(move || {
            let receipt = execute_paged_save_job(job, &destination).unwrap();
            assert_eq!(fs::read(receipt.path).unwrap(), &bytes[..length]);
        })
        .join()
        .unwrap();
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{nonce}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn open_cached_preserves_original_bytes_and_reuses_warm_cache() {
        let dir = unique_temp_dir("pa-local-vp-cache");
        let cache = dir.join("cache");
        let input = dir.join("input.pcap");
        let replacement = dir.join("replacement.pcap");
        let exported = dir.join("export.pcap");
        let original = include_bytes!("../../../fixtures/demo_traffic.pcap");
        fs::write(&input, original).unwrap();

        let opened = Recording::open_cached(&input, Some(&cache)).unwrap();
        assert_eq!(opened.cache_outcome, CacheOutcome::ColdBuild);
        assert_eq!(opened.offline_format(), "pcap");
        opened.save_original(&exported).unwrap();
        assert_eq!(fs::read(&exported).unwrap(), original);

        // Warm cache hit on unchanged file.
        let warm = Recording::open_cached(&input, Some(&cache)).unwrap();
        assert_eq!(warm.cache_outcome, CacheOutcome::WarmHit);

        // Replacing the file on disk does not corrupt the already-opened snapshot.
        let mut changed = original.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&replacement, &changed).unwrap();
        fs::rename(&replacement, &input).unwrap();

        let final_frame = opened
            .history
            .lock()
            .unwrap()
            .detail(opened.frames)
            .unwrap()
            .packet
            .data;
        assert_eq!(final_frame.last(), original.last());

        let reopened = Recording::open_cached(&input, Some(&cache)).unwrap();
        assert_eq!(reopened.cache_outcome, CacheOutcome::ColdBuild);
        let new_final = reopened
            .history
            .lock()
            .unwrap()
            .detail(reopened.frames)
            .unwrap()
            .packet
            .data;
        assert_eq!(new_final.last(), changed.last());

        drop(opened);
        drop(warm);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scratch_fallback_cleans_up_automatically_on_drop() {
        let dir = unique_temp_dir("pa-local-vp-scratch");
        let input = dir.join("input.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();

        let opened = Recording::open_cached(&input, None).unwrap();
        assert_eq!(opened.cache_outcome, CacheOutcome::ScratchFallback);
        let scratch_dir = opened.directory.clone();
        assert!(scratch_dir.is_dir());
        drop(opened);
        assert!(!scratch_dir.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filter_translates_full_supported_predicate_set_and_rejects_unsupported() {
        let make = |relation, predicate| {
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation,
                    predicate,
                }],
            )
            .unwrap()
        };

        // Protocol + IsNot
        let not_arp = filter(
            &make(
                FilterRelation::IsNot,
                FilterPredicate::Protocol("ARP".into()),
            ),
            Some(0),
        )
        .unwrap();
        assert_eq!(
            not_arp.local_expression.as_deref(),
            Some(&QueryExpr::IsNot(Box::new(QueryExpr::Protocol("ARP".into()))))
        );

        // CIDR -> AddressRange
        let cidr = filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::Address {
                    direction: AddressDirection::Source,
                    matcher: "192.0.2.0/24".parse().unwrap(),
                },
            ),
            Some(0),
        )
        .unwrap();
        assert_eq!(
            cidr.local_expression.as_deref(),
            Some(&QueryExpr::AddressRange {
                low: vec![192, 0, 2, 0],
                high: vec![192, 0, 2, 255],
                side: Side::Source,
            })
        );

        // Port, CapturedLength, LinkType, Interface, Truncated, ProcessId, ProcessName, Direction
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::Port {
                    direction: AddressDirection::Destination,
                    range: 80..=443,
                }
            ),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::CapturedLength(64..=1500)
            ),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(FilterRelation::Is, FilterPredicate::LinkType(1)),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::Interface {
                    section: 0,
                    interface: 1,
                }
            ),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(FilterRelation::Is, FilterPredicate::Truncated(true)),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(FilterRelation::Is, FilterPredicate::ProcessId(42)),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::ProcessName("demo-curl".into())
            ),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::Direction(protocol_analyzer_core::PacketDirection::Inbound)
            ),
            Some(0)
        )
        .is_ok());

        // Text and absent observations are queryable on disk too.
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::TextContains("http".into())
            ),
            Some(0)
        )
        .is_ok());
        assert!(filter(
            &make(
                FilterRelation::Is,
                FilterPredicate::Unknown(crate::source::packet_filter::UnknownField::Protocol)
            ),
            Some(0)
        )
        .is_ok());
    }

    #[test]
    fn auto_threshold_and_overrides_decide_paging_policy() {
        assert_eq!(AUTO_PAGED_MIN_BYTES, 1024 * 1024);
        assert!(!should_page_with_size(
            AUTO_PAGED_MIN_BYTES - 1,
            None,
            None,
            true
        ));
        assert!(should_page_with_size(
            AUTO_PAGED_MIN_BYTES,
            None,
            None,
            true
        ));
        assert!(!should_page_with_size(
            AUTO_PAGED_MIN_BYTES * 4,
            Some(OsStr::new("0")),
            None,
            true
        ));
        assert!(should_page_with_size(
            1024,
            Some(OsStr::new("1")),
            None,
            false
        ));
        assert!(should_page_with_size(1024, None, Some(true), false));
        assert!(!should_page_with_size(
            AUTO_PAGED_MIN_BYTES * 4,
            Some(OsStr::new("1")),
            Some(false),
            true
        ));
    }

    #[test]
    fn selection_export_and_save_reject_sibling_cache_slots_and_cache_root() {
        let dir = unique_temp_dir("pa-local-vp-sibling-export");
        let cache = dir.join("cache");
        let input_a = dir.join("a.pcap");
        let input_b = dir.join("b.pcap");
        let original = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let mut modified = original.to_vec();
        *modified.last_mut().unwrap() ^= 1;
        fs::write(&input_a, original).unwrap();
        fs::write(&input_b, &modified).unwrap();

        let rec_a = Recording::open_cached(&input_a, Some(&cache)).unwrap();
        let rec_b = Recording::open_cached(&input_b, Some(&cache)).unwrap();
        assert_ne!(rec_a.directory, rec_b.directory);

        let section = &rec_a.sections[0];
        let (start_ns, end_ns) = section.bounds.absolute();
        let full_scope = Scope {
            local_section: Some(section.id),
            through_id: rec_a.frames,
            start_ns,
            end_ns,
            filter: Filter::default(),
        };

        for forbidden in [
            rec_a.directory.join("same-slot.pcapng"),
            rec_b.directory.join("sibling-slot.pcapng"),
            cache.join("slots").join("in-slots.pcapng"),
            cache.join("in-root.pcapng"),
        ] {
            let err = rec_a
                .prepare_selection_export(full_scope.clone())
                .unwrap()
                .write_new(&forbidden)
                .unwrap_err();
            assert!(
                err.contains("分页缓存目录之外"),
                "expected cache-root rejection for {}, got: {err}",
                forbidden.display()
            );
            assert!(
                !forbidden.exists(),
                "rejected export path should not be created: {}",
                forbidden.display()
            );
        }

        assert!(rec_a
            .save_original(&rec_b.directory.join("orig-in-sibling.pcap"))
            .is_err());

        let valid = dir.join("exported.pcapng");
        let exported = rec_a
            .prepare_selection_export(full_scope)
            .unwrap()
            .write_new(&valid)
            .unwrap();
        assert_eq!(exported, rec_a.frames);
        assert!(valid.is_file());

        drop(rec_a);
        drop(rec_b);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reader_worker_shutdown_joins_thread_and_closes_reader_before_dropping_scratch() {
        use std::time::Duration;
        let root = crate::source::background_save_tests::TestDirectory::new();
        let input = root.0.join("shutdown-sealed.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let record = Recording::open_cached(&input, None).unwrap();
        assert_eq!(record.cache_outcome, CacheOutcome::ScratchFallback);
        let scratch = record.directory.clone();
        let section = &record.sections[0];
        let expected_frames = section.frames;
        let (start_ns, end_ns) = section.bounds.absolute();
        let spec = LocalPagedReaderSpec::Sealed {
            directory: record.directory.clone(),
            sections: record.sections.clone(),
            frames: record.frames,
            scope: Scope {
                local_section: Some(section.id),
                through_id: record.frames,
                start_ns,
                end_ns,
                filter: Filter::default(),
            },
            _owner: Some(record.history.clone()),
        };

        let ctx = eframe::egui::Context::default();
        let mut worker = ReaderWorker::default();
        let ticket = worker
            .submit("shutdown-test", &ctx, spec, |reader, _| {
                let PagedReader::File { history, query, .. } = reader else {
                    unreachable!()
                };
                Ok(history.count_matching(query).unwrap())
            })
            .unwrap();
        let count = ticket
            .reply
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(count, expected_frames);
        assert!(worker.handle.is_some());

        // Dropping the outer Recording must NOT unlink the scratch dir while
        // CachedLocalReader in the worker still holds SQLite open.
        drop(record);
        assert!(scratch.is_dir());

        // Synchronous shutdown joins the worker thread, drops SQLite before
        // dropping the storage lease, and leaves the scratch directory cleaned up.
        worker.shutdown();
        assert!(worker.wake.is_none());
        assert!(worker.handle.is_none());
        assert!(!scratch.exists());

        // Idempotent second shutdown.
        worker.shutdown();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reader_worker_shutdown_closes_active_reader_before_dropping_scratch() {
        use protocol_analyzer_core::{FileCaptureStream, SourceMetadata};
        use std::time::Duration;

        let root = crate::source::background_save_tests::TestDirectory::new();
        let original = root.0.join("shutdown-active.pcapng");
        let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        fs::write(&original, bytes).unwrap();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(bytes.as_slice())).unwrap();
        let writer = fs::OpenOptions::new().write(true).open(&original).unwrap();
        let source = SourceId {
            host: String::new(),
            profile: PROFILE,
            profile_id: String::new(),
            generation: None,
            started_ns: None,
            session: "shutdown-active".into(),
            interface: "en0".into(),
        };
        let (active_rec, mut index) = ActiveRecording::prepare_for_test(
            &original,
            writer,
            source,
            SourceMetadata {
                backend: "test".into(),
                interface: Some("en0".into()),
                clock: None,
            },
        )
        .unwrap();
        let scratch_root = active_rec.scratch.root.clone();
        let prefix = index
            .commit(vec![stream.next_frame().unwrap().unwrap()])
            .unwrap();
        let window = ActiveWindow::new(prefix).unwrap();
        drop(index);

        let first_id = window.sections[0].id;
        let (start_ns, end_ns) = window.sections[0].bounds.absolute();
        let spec = LocalPagedReaderSpec::Active {
            prefix: window.prefix,
            sections: window.sections,
            scope: Scope {
                local_section: Some(first_id),
                through_id: 1,
                start_ns,
                end_ns,
                filter: Filter::default(),
            },
            _recording: Some(Arc::clone(&active_rec)),
        };

        let ctx = eframe::egui::Context::default();
        let mut worker = ReaderWorker::default();
        let ticket = worker
            .submit("shutdown-active-test", &ctx, spec, |reader, _| {
                let PagedReader::File { history, query, .. } = reader else {
                    unreachable!()
                };
                Ok(history.count_matching(query).unwrap())
            })
            .unwrap();
        assert_eq!(
            ticket
                .reply
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            1
        );

        // Dropping the caller's Arc<ActiveRecording> keeps Scratch alive while
        // the worker's CachedLocalReader still holds the open SQLite reader.
        drop(active_rec);
        assert!(scratch_root.is_dir());

        // Shutdown joins the worker thread, closes SQLite first, then drops Scratch.
        worker.shutdown();
        assert!(worker.handle.is_none());
        assert!(!scratch_root.exists());
    }

    #[test]
    fn execute_and_reader_worker_respect_cooperative_cancellation() {
        use std::time::Duration;
        let root = crate::source::background_save_tests::TestDirectory::new();
        let input = root.0.join("cancel-test.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let record = Recording::open_cached(&input, None).unwrap();
        let section = &record.sections[0];
        let (start_ns, end_ns) = section.bounds.absolute();
        let full_scope = Scope {
            local_section: Some(section.id),
            through_id: record.frames,
            start_ns,
            end_ns,
            filter: Filter::default(),
        };
        let history = record.history.lock().unwrap();
        let requests = [
            Request::Rows {
                scope: full_scope.clone(),
                before_id: None,
                limit: 64,
            },
            Request::LocalCount {
                scope: full_scope.clone(),
                through: None,
            },
            Request::LocalProtocolFacets {
                scope: full_scope.clone(),
            },
            Request::LocalAnalytics {
                scope: full_scope.clone(),
            },
            Request::LocalFlow {
                through_id: record.frames,
                packet_id: 1,
            },
            Request::LocalStep {
                scope: full_scope.clone(),
                playhead_ns: start_ns,
                cursor: None,
                forward: true,
            },
            Request::ReplayRows {
                scope: full_scope.clone(),
                through: None,
            },
            Request::Detail {
                through_id: record.frames,
                packet_id: 1,
            },
            Request::ProtocolBuckets {
                scope: full_scope.clone(),
                width_ns: (end_ns - start_ns).max(1),
                after_id: None,
            },
        ];

        // 1. Pre-cancelled execute() returns the clean cancellation error across every query kind.
        for request in &requests {
            let err = execute(&history, &record.sections, record.frames, request, || true)
                .expect_err("cancelled execute must fail cleanly");
            assert!(
                matches!(err, Failure::Failed(ref msg) if msg == "视窗查询已取消"),
                "expected clean cancellation error, got {err:?}"
            );
        }

        // 2. Direct execute_interruptible with an already-set AtomicBool aborts via LocalHistory::interruptible
        //    and resets the SQLite progress handler so subsequent queries succeed cleanly.
        let cancelled = AtomicBool::new(true);
        let err = execute_interruptible(
            &history,
            &record.sections,
            record.frames,
            &requests[1],
            &cancelled,
            &|| false,
        )
        .expect_err("interruptible query with set AtomicBool must abort");
        assert!(
            matches!(err, Failure::Failed(ref msg) if msg == "视窗查询已取消"),
            "expected clean cancellation error, got {err:?}"
        );

        cancelled.store(false, Ordering::Release);
        let count_data = execute(
            &history,
            &record.sections,
            record.frames,
            &requests[1],
            || cancelled.load(Ordering::Acquire),
        )
        .expect("uncancelled execute must succeed after prior cancellation");
        assert!(matches!(
            count_data,
            Data::LocalCount { count, .. } if count == section.frames
        ));
        drop(history);

        // 3. ReaderWorker wraps File jobs in interruptible() and drops cancelled results cleanly.
        let spec = LocalPagedReaderSpec::Sealed {
            directory: record.directory.clone(),
            sections: record.sections.clone(),
            frames: record.frames,
            scope: full_scope,
            _owner: Some(record.history.clone()),
        };
        let ctx = eframe::egui::Context::default();
        let mut worker = ReaderWorker::default();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let ticket = worker
            .submit("cancel-worker", &ctx, spec.clone(), move |reader, stop| {
                let PagedReader::File { history, query, .. } = reader else {
                    unreachable!()
                };
                entered_tx.send(()).unwrap();
                resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(stop.load(Ordering::Acquire));
                history.count_matching(query).map_err(|e| e.to_string())
            })
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(ticket);
        resume_tx.send(()).unwrap();

        let follow_up = worker
            .submit("cancel-worker", &ctx, spec, |reader, _| {
                let PagedReader::File { history, query, .. } = reader else {
                    unreachable!()
                };
                history.count_matching(query).map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(
            follow_up
                .reply
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            section.frames
        );
        worker.shutdown();
    }
}
