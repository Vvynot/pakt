//! Private workbench preferences. Session-bound rules require an explicit,
//! stable recording identity supplied and checked by the caller.
use crate::source::packet_filter::{codec, FilterPredicate, PacketFilterSet};
use crate::theme::UiIssue;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
const SCHEMA_V1: &str = "protocol-analyzer-workbench-v1";
const SCHEMA_V2: &str = "protocol-analyzer-workbench-v2";
const SCHEMA: &str = "protocol-analyzer-workbench-v3";
#[cfg(target_os = "windows")]
pub const DEFAULT_INTERFACE_SCALE: u16 = 100;
#[cfg(not(target_os = "windows"))]
pub const DEFAULT_INTERFACE_SCALE: u16 = 110;
pub const DEFAULT_RIGHT_PANE_RATIO_MILLI: u16 = 382;
pub const MIN_RIGHT_PANE_RATIO_MILLI: u16 = 200;
pub const MAX_RIGHT_PANE_RATIO_MILLI: u16 = 650;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_RULES: usize = 256;
static NEXT: AtomicU64 = AtomicU64::new(0);
// Analyzer's startup and autosave entry points return io::Result without a UI
// context. Keep the issue on their UI thread, scoped to the application file.
thread_local! {
    static APPLICATION_ISSUES: std::cell::RefCell<[Option<UiIssue>; 2]> = const {
        std::cell::RefCell::new([None, None])
    };
}

pub(super) fn application_issue(remote: bool) -> Option<UiIssue> {
    APPLICATION_ISSUES.with_borrow(|issues| issues[usize::from(remote)].clone())
}

#[derive(Debug)]
struct PreferenceIssueError {
    issue: UiIssue,
    source: io::Error,
}

impl std::fmt::Display for PreferenceIssueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.issue.title)
    }
}

impl std::error::Error for PreferenceIssueError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn application_result<T>(
    remote: bool,
    result: io::Result<T>,
    issue_for: impl FnOnce(&io::Error) -> UiIssue,
) -> io::Result<T> {
    let result = result.map_err(|source| {
        let issue = issue_for(&source);
        APPLICATION_ISSUES
            .with_borrow_mut(|issues| issues[usize::from(remote)] = Some(issue.clone()));
        io::Error::new(source.kind(), PreferenceIssueError { issue, source })
    });
    if result.is_ok() {
        APPLICATION_ISSUES.with_borrow_mut(|issues| issues[usize::from(remote)] = None);
    }
    result
}

fn load_issue(error: &io::Error) -> UiIssue {
    UiIssue {
        title: if error.kind() == io::ErrorKind::InvalidData {
            "设置文件格式异常，已使用默认配置"
        } else {
            "无法读取设置，已使用默认配置"
        }
        .into(),
        guidance: Some("本次运行可调整界面，原设置文件会保留。".into()),
        technical_detail: Some(error.to_string()),
    }
}

pub(super) fn save_issue(error: &io::Error) -> UiIssue {
    if let Some(error) = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<PreferenceIssueError>())
    {
        return error.issue.clone();
    }
    UiIssue {
        title: "保存设置失败，原设置文件已保留".into(),
        guidance: Some("本次运行仍会使用当前设置。".into()),
        technical_detail: Some(error.to_string()),
    }
}

fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn unsafe_file(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, s)
}
#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
}
fn is_private_metadata(m: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        m.uid() == unsafe { geteuid() } && m.mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleScope {
    Portable,
    Recording(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRule {
    pub name: String,
    pub filter: PacketFilterSet,
    pub visible: bool,
    pub pin_to_status_bar: bool,
    pub scope: RuleScope,
    pub auto_named: Option<bool>,
}
impl SavedRule {
    /// Only use a recording-scoped rule when the same verified identity is open.
    pub fn applies_to(&self, recording_identity: Option<&str>) -> bool {
        match &self.scope {
            RuleScope::Portable => true,
            RuleScope::Recording(id) => recording_identity == Some(id.as_str()),
        }
    }
}

/// Returns `true` when `name` is blank or matches an automatically derived
/// label for `filter`, allowing pure condition-named track migration.
#[allow(dead_code)]
pub fn looks_like_filter_name(name: &str, filter: &PacketFilterSet) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || [crate::i18n::Language::En, crate::i18n::Language::ZhCn]
            .into_iter()
            .any(|lang| {
                trimmed == crate::packet_filter_ui::filter_label_localized(lang, filter)
                    || trimmed
                        == crate::packet_filter_ui::compact_filter_label_localized(lang, filter)
            })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkbenchPreferences {
    pub interface_scale: u16,
    pub auto_apps: bool,
    pub auto_processes: bool,
    pub right_page: String,
    pub inspector_embedded: bool,
    pub right_pane_ratio_milli: u16,
    pub rules: Vec<SavedRule>,
}
impl Default for WorkbenchPreferences {
    fn default() -> Self {
        Self {
            interface_scale: DEFAULT_INTERFACE_SCALE,
            auto_apps: true,
            auto_processes: true,
            right_page: "filter".into(),
            inspector_embedded: false,
            right_pane_ratio_milli: DEFAULT_RIGHT_PANE_RATIO_MILLI,
            rules: Vec::new(),
        }
    }
}
fn session_bound(set: &PacketFilterSet) -> bool {
    set.groups().flatten().flatten().any(|c| {
        matches!(
            c.predicate,
            FilterPredicate::TransportFlow(_)
                | FilterPredicate::Application(_)
                | FilterPredicate::ProcessId(_)
                | FilterPredicate::Interface { .. }
        )
    })
}
fn validate(p: &WorkbenchPreferences) -> io::Result<()> {
    if !(90..=130).contains(&p.interface_scale)
        || !p.interface_scale.is_multiple_of(10)
        || !(MIN_RIGHT_PANE_RATIO_MILLI..=MAX_RIGHT_PANE_RATIO_MILLI)
            .contains(&p.right_pane_ratio_milli)
        || p.rules.len() > MAX_RULES
        || !matches!(
            p.right_page.as_str(),
            "filter" | "packets" | "details" | "analysis"
        )
    {
        return Err(invalid("invalid workbench preferences"));
    }
    for r in &p.rules {
        if (r.name.trim().is_empty() && r.auto_named != Some(true))
            || r.name.len() > 512
            || r.filter.is_empty()
        {
            return Err(invalid("invalid saved rule"));
        }
        match &r.scope {
            RuleScope::Portable if session_bound(&r.filter) => {
                return Err(invalid(
                    "recording-bound rule requires a recording identity",
                ))
            }
            RuleScope::Recording(id) if id.is_empty() || id.len() > 512 => {
                return Err(invalid("invalid recording identity"))
            }
            _ => {}
        }
        // Also enforce codec complexity limits on writes.
        codec::decode(&codec::encode(&r.filter)).map_err(|_| invalid("invalid saved filter"))?;
    }
    Ok(())
}
pub fn application_path() -> io::Result<PathBuf> {
    if let Some(path) = std::env::var_os("PROTOCOL_ANALYZER_WORKBENCH_PREFERENCES") {
        return override_path(path);
    }
    #[cfg(target_os = "macos")]
    {
        Ok(PathBuf::from(
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| invalid("HOME unavailable"))?,
        )
        .join("Library/Application Support/Protocol Analyzer/workbench-v2.json"))
    }
    #[cfg(target_os = "windows")]
    {
        let base = ["APPDATA", "LOCALAPPDATA"]
            .into_iter()
            .find_map(|key| {
                std::env::var_os(key)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
            })
            .ok_or_else(|| invalid("APPDATA unavailable"))?;
        Ok(base.join("Protocol Analyzer").join("workbench-v2.json"))
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Ok(xdg.join("protocol-analyzer").join("workbench-v2.json"));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| invalid("HOME unavailable"))?;
        Ok(home
            .join(".config")
            .join("protocol-analyzer")
            .join("workbench-v2.json"))
    }
}

/// Remote rules live beside the local preferences, preserving the original
/// schema and file for older application versions and explicit overrides.
pub fn remote_application_path() -> io::Result<PathBuf> {
    let path = application_path()?;
    let mut name = path.as_os_str().to_os_string();
    name.push(".remote");
    Ok(PathBuf::from(name))
}

/// The override is a complete, isolated path; only the normal application
/// location may fall back to the older application's file.
#[cfg_attr(test, allow(dead_code))]
pub fn load_application() -> io::Result<Option<WorkbenchPreferences>> {
    let result = application_path().and_then(|path| {
        let legacy = std::env::var_os("PROTOCOL_ANALYZER_WORKBENCH_PREFERENCES")
            .is_none()
            .then(|| path.with_file_name("workbench.json"));
        load_with_legacy(&path, legacy.as_deref())
    });
    application_result(false, result, load_issue)
}

fn load_with_legacy(
    path: &Path,
    legacy: Option<&Path>,
) -> io::Result<Option<WorkbenchPreferences>> {
    match read_preferences(path)? {
        Some(preferences) => Ok(Some(preferences)),
        None => match legacy {
            Some(path) => read_preferences(path),
            None => Ok(None),
        },
    }
}
fn override_path(path: std::ffi::OsString) -> io::Result<PathBuf> {
    let path = PathBuf::from(path);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(invalid(
            "workbench preferences override must be an absolute file path",
        ));
    }
    Ok(path)
}
pub fn encode(p: &WorkbenchPreferences) -> io::Result<Vec<u8>> {
    validate(p)?;
    let rules: Vec<Value> = p
        .rules
        .iter()
        .map(|r| {
            let mut obj = serde_json::Map::with_capacity(6);
            obj.insert("name".into(), json!(r.name));
            obj.insert("filter".into(), codec::encode(&r.filter));
            obj.insert("visible".into(), json!(r.visible));
            obj.insert("pin_to_status_bar".into(), json!(r.pin_to_status_bar));
            obj.insert(
                "recording".into(),
                match &r.scope {
                    RuleScope::Portable => Value::Null,
                    RuleScope::Recording(id) => json!(id),
                },
            );
            if let Some(auto_named) = r.auto_named {
                obj.insert("auto_named".into(), json!(auto_named));
            }
            Value::Object(obj)
        })
        .collect();
    let bytes = serde_json::to_vec(&json!({
        "schema": SCHEMA,
        "interface_scale": p.interface_scale,
        "auto_apps": p.auto_apps,
        "auto_processes": p.auto_processes,
        "right_page": p.right_page,
        "inspector_embedded": p.inspector_embedded,
        "right_pane_ratio_milli": p.right_pane_ratio_milli,
        "rules": rules
    }))
    .map_err(|_| invalid("cannot encode preferences"))?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid("preferences too large"));
    }
    Ok(bytes)
}
pub fn decode(bytes: &[u8]) -> io::Result<WorkbenchPreferences> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid("preferences too large"));
    }
    let root: Value = serde_json::from_slice(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let o = root
        .as_object()
        .filter(|o| {
            matches!(
                (o.get("schema").and_then(Value::as_str), o.len()),
                (Some(SCHEMA_V1), 5) | (Some(SCHEMA_V2), 6) | (Some(SCHEMA), 8)
            )
        })
        .ok_or_else(|| invalid("unsupported preferences schema"))?;
    let rules = o
        .get("rules")
        .and_then(Value::as_array)
        .filter(|a| a.len() <= MAX_RULES)
        .ok_or_else(|| invalid("invalid rules"))?;
    let mut out = Vec::with_capacity(rules.len());
    for r in rules {
        let r = r
            .as_object()
            .filter(|r| {
                let expected = 4
                    + usize::from(r.contains_key("auto_named"))
                    + usize::from(r.contains_key("pin_to_status_bar"));
                r.len() == expected
            })
            .ok_or_else(|| invalid("invalid rule"))?;
        let scope = match r.get("recording") {
            Some(Value::Null) => RuleScope::Portable,
            Some(Value::String(id)) => RuleScope::Recording(id.clone()),
            _ => return Err(invalid("invalid rule scope")),
        };
        let auto_named = match r.get("auto_named") {
            None => None,
            Some(Value::Bool(flag)) => Some(*flag),
            Some(_) => return Err(invalid("invalid rule auto_named")),
        };
        let pin_to_status_bar = match r.get("pin_to_status_bar") {
            None => true,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err(invalid("invalid rule pin_to_status_bar")),
        };
        out.push(SavedRule {
            name: r
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("invalid rule name"))?
                .into(),
            filter: codec::decode(r.get("filter").ok_or_else(|| invalid("missing filter"))?)
                .map_err(|_| invalid("invalid filter"))?,
            visible: r
                .get("visible")
                .and_then(Value::as_bool)
                .ok_or_else(|| invalid("invalid visibility"))?,
            pin_to_status_bar,
            scope,
            auto_named,
        });
    }
    let schema = o.get("schema").and_then(Value::as_str);
    let p = WorkbenchPreferences {
        interface_scale: if schema == Some(SCHEMA_V1) {
            DEFAULT_INTERFACE_SCALE
        } else {
            o.get("interface_scale")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| invalid("invalid interface scale"))?
        },
        auto_apps: o
            .get("auto_apps")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("invalid auto apps"))?,
        auto_processes: o
            .get("auto_processes")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("invalid auto processes"))?,
        right_page: o
            .get("right_page")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("invalid page"))?
            .into(),
        inspector_embedded: if schema == Some(SCHEMA) {
            o.get("inspector_embedded")
                .and_then(Value::as_bool)
                .ok_or_else(|| invalid("invalid inspector mode"))?
        } else {
            false
        },
        right_pane_ratio_milli: if schema == Some(SCHEMA) {
            o.get("right_pane_ratio_milli")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| invalid("invalid right pane ratio"))?
        } else {
            DEFAULT_RIGHT_PANE_RATIO_MILLI
        },
        rules: out,
    };
    validate(&p)?;
    Ok(p)
}
fn target(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() && is_private_metadata(&m) => Ok(()),
        Ok(_) => Err(unsafe_file("preferences target must be owner-private")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
pub fn load(path: &Path) -> io::Result<Option<WorkbenchPreferences>> {
    let result = read_preferences(path);
    if remote_application_path().is_ok_and(|remote| remote == path) {
        application_result(true, result, load_issue)
    } else {
        result
    }
}

fn read_preferences(path: &Path) -> io::Result<Option<WorkbenchPreferences>> {
    read_private(path)?.as_deref().map(decode).transpose()
}

/// Shared by independent UI preference domains. Keep the old workbench
/// schema readable by previous installations and never rewrite an unknown file.
pub(super) fn read_private(path:&Path) -> io::Result<Option<Vec<u8>>> {
    target(path)?;
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    if !m.file_type().is_file() || !is_private_metadata(&m) {
        return Err(unsafe_file("preferences file must be owner-private"));
    }
    if m.len() > MAX_BYTES as u64 {
        return Err(invalid("preferences too large"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() {
        return Err(invalid("preferences changed while reading"));
    }
    Ok(Some(bytes))
}
/// Writes atomically only after validating any existing file; callers must not
/// call this after load failed, so corrupt input remains available for recovery.
pub fn store(path: &Path, p: &WorkbenchPreferences) -> io::Result<()> {
    let mut replaced = false;
    let result = store_preferences(path, p, &mut replaced);
    let remote = if application_path().is_ok_and(|local| local == path) {
        false
    } else if remote_application_path().is_ok_and(|remote| remote == path) {
        true
    } else {
        return result;
    };
    application_result(remote, result, |error| {
        if replaced {
            UiIssue {
                title: "设置已替换，无法确认写入磁盘".into(),
                guidance: None,
                technical_detail: Some(error.to_string()),
            }
        } else {
            save_issue(error)
        }
    })
}

fn store_preferences(path: &Path, p: &WorkbenchPreferences, replaced: &mut bool) -> io::Result<()> {
    let bytes = encode(p)?;
    store_private(path,&bytes,replaced, |data|decode(data).map(|_|()))
}

pub(super) fn store_private(path:&Path,bytes:&[u8],replaced:&mut bool,verify:impl Fn(&[u8])->io::Result<()>) -> io::Result<()> {
    if bytes.len()>MAX_BYTES {return Err(invalid("preferences too large"))}
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing preferences directory"))?;
    match fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_dir() && is_private_metadata(&m) => {}
        Ok(_) => return Err(unsafe_file("preferences directory must be private")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e),
    }
    target(path)?;
    if let Some(old)=read_private(path)? {
        verify(&old)?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| invalid("missing filename"))?
        .to_string_lossy();
    for _ in 0..32 {
        let tmp = parent.join(format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = match options.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            target(path)?;
            fs::rename(&tmp, path)?;
            *replaced = true;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        return result;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate temporary preferences",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_decoded_packet_filter_preserves_its_value_and_display_name() {
        use crate::source::packet_filter::DecodedField;
        let filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: DecodedField::HttpHost.predicate("HTTP Header: Host", "Example.Org"),
            }],
        )
        .unwrap();
        let mut preferences = WorkbenchPreferences::default();
        preferences.rules.push(SavedRule {
            name: "HTTP 主机 Example.Org".into(),
            filter,
            visible: true,
            pin_to_status_bar: true,
            scope: RuleScope::Portable,
            auto_named: Some(false),
        });
        let restored = decode(&encode(&preferences).unwrap()).unwrap();
        assert_eq!(restored, preferences);
        assert_eq!(
            crate::packet_filter_ui::filter_label(&restored.rules[0].filter),
            "HTTP 主机 等于 Example.Org"
        );
    }

    #[test]
    fn appearance_migrates_v1_and_rejects_invalid_values() {
        let old = br#"{"schema":"protocol-analyzer-workbench-v1","auto_apps":true,"auto_processes":false,"right_page":"packets","rules":[]}"#;
        let mut prefs = decode(old).unwrap();
        assert_eq!(prefs.interface_scale, DEFAULT_INTERFACE_SCALE);
        assert!(!prefs.auto_processes);
        prefs.interface_scale = 130;
        assert_eq!(decode(&encode(&prefs).unwrap()).unwrap(), prefs);
        prefs.interface_scale = 135;
        assert!(encode(&prefs).is_err());
        let invalid = br#"{"schema":"protocol-analyzer-workbench-v2","interface_scale":140,"auto_apps":true,"auto_processes":true,"right_page":"filter","rules":[]}"#;
        assert!(decode(invalid).is_err());
        let extra = br#"{"schema":"protocol-analyzer-workbench-v1","interface_scale":110,"auto_apps":true,"auto_processes":true,"right_page":"filter","rules":[]}"#;
        assert!(decode(extra).is_err());
    }

    #[test]
    fn appearance_scale_persists_to_private_scratch_file() {
        let parent = std::env::temp_dir().join(format!(
            "pa-appearance-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let file = parent.join("settings.json");
        let prefs = WorkbenchPreferences {
            interface_scale: 130,
            ..Default::default()
        };
        store(&file, &prefs).unwrap();
        assert_eq!(load(&file).unwrap(), Some(prefs));
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn legacy_is_read_only_and_new_file_takes_precedence() {
        let parent = std::env::temp_dir().join(format!(
            "pa-migration-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let old = parent.join("workbench.json");
        let new = parent.join("workbench-v2.json");
        let old_bytes = br#"{"schema":"protocol-analyzer-workbench-v1","auto_apps":false,"auto_processes":true,"right_page":"packets","rules":[]}"#;
        fs::write(&old, old_bytes).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_with_legacy(&new, None).unwrap().is_none());
        let mut prefs = load_with_legacy(&new, Some(&old)).unwrap().unwrap();
        assert!(!prefs.auto_apps);
        prefs.interface_scale = 130;
        store(&new, &prefs).unwrap();
        assert_eq!(load_with_legacy(&new, Some(&old)).unwrap(), Some(prefs));
        assert_eq!(fs::read(&old).unwrap(), old_bytes);
        fs::write(&new, b"corrupt").unwrap();
        assert!(load_with_legacy(&new, Some(&old)).is_err());
        fs::remove_dir_all(parent).unwrap();
    }
    use crate::source::packet_filter::{FilterCondition, FilterMode, FilterRelation};
    #[test]
    fn persisted_rules_preserve_scope_and_bad_files_are_not_overwritten() {
        let filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessId(17),
            }],
        )
        .unwrap();
        let mut p = WorkbenchPreferences::default();
        p.rules.push(SavedRule {
            name: "recorded process".into(),
            filter,
            visible: true,
            pin_to_status_bar: true,
            scope: RuleScope::Portable,
            auto_named: Some(false),
        });
        assert!(encode(&p).is_err());
        p.rules[0].scope = RuleScope::Recording("verified-recording".into());
        assert!(!p.rules[0].applies_to(Some("other")));
        assert!(p.rules[0].applies_to(Some("verified-recording")));
        assert_eq!(decode(&encode(&p).unwrap()).unwrap(), p);
        let flow = protocol_analyzer_core::TransportFlowKey {
            vlan: Some(Default::default()),
            section: 0,
            interface: 2,
            protocol: protocol_analyzer_core::TransportProtocol::Tcp,
            a: "192.0.2.1:443".parse().unwrap(),
            b: "192.0.2.2:50000".parse().unwrap(),
        };
        let mut flow_rule = SavedRule {
            name: "flow".into(),
            filter: PacketFilterSet::for_transport_flow(flow),
            visible: true,
            pin_to_status_bar: true,
            scope: RuleScope::Portable,
            auto_named: Some(false),
        };
        p.rules.push(flow_rule.clone());
        assert!(encode(&p).is_err());
        flow_rule.scope = RuleScope::Recording("verified-recording".into());
        *p.rules.last_mut().unwrap() = flow_rule;
        assert_eq!(decode(&encode(&p).unwrap()).unwrap(), p);
        assert!(!p.rules.last().unwrap().applies_to(None));
        let parent = std::env::temp_dir().join(format!(
            "pa-workbench-prefs-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let file = parent.join("settings.json");
        fs::write(&file, b"corrupt").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store(&file, &p).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"corrupt");
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn test_override_requires_an_absolute_file_path() {
        assert!(override_path("relative/file.json".into()).is_err());
        assert!(override_path("".into()).is_err());
        let sample = if cfg!(windows) {
            r"C:\tmp\workbench.json"
        } else {
            "/tmp/workbench.json"
        };
        assert_eq!(override_path(sample.into()).unwrap(), PathBuf::from(sample));
    }

    #[test]
    fn exact_process_name_rule_is_portable_but_app_key_is_not() {
        let rule = |predicate| {
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate,
                }],
            )
            .unwrap()
        };
        let mut prefs = WorkbenchPreferences::default();
        prefs.rules.push(SavedRule {
            name: "Recorded name".into(),
            filter: rule(FilterPredicate::ProcessName("example".into())),
            visible: true,
            pin_to_status_bar: true,
            scope: RuleScope::Portable,
            auto_named: Some(true),
        });
        assert_eq!(decode(&encode(&prefs).unwrap()).unwrap(), prefs);
        prefs.rules[0].filter = rule(FilterPredicate::Application(Some(crate::source::AppKey {
            effective: false,
            pid: Some(17),
            name: Some("example".into()),
        })));
        assert!(encode(&prefs).is_err());
    }

    #[test]
    fn v2_migrates_to_v3_and_persists_inspector_and_pane_ratio() {
        let v2 = br#"{"schema":"protocol-analyzer-workbench-v2","interface_scale":120,"auto_apps":true,"auto_processes":false,"right_page":"packets","rules":[]}"#;
        let mut prefs = decode(v2).unwrap();
        assert_eq!(prefs.interface_scale, 120);
        assert!(!prefs.inspector_embedded);
        assert_eq!(prefs.right_pane_ratio_milli, DEFAULT_RIGHT_PANE_RATIO_MILLI);
        prefs.inspector_embedded = true;
        prefs.right_pane_ratio_milli = 450;
        let encoded = encode(&prefs).unwrap();
        assert_eq!(decode(&encoded).unwrap(), prefs);
        prefs.right_pane_ratio_milli = 100;
        assert!(encode(&prefs).is_err());
        prefs.right_pane_ratio_milli = 800;
        assert!(encode(&prefs).is_err());
    }

    #[test]
    fn saved_rule_auto_named_roundtrips_and_decodes_legacy_four_key_rules() {
        let tcp = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let legacy_json = serde_json::to_vec(&json!({
            "schema": SCHEMA_V2,
            "interface_scale": 110,
            "auto_apps": true,
            "auto_processes": true,
            "right_page": "filter",
            "rules": [{
                "name": "协议 等于 TCP",
                "filter": codec::encode(&tcp),
                "visible": true,
                "recording": null
            }]
        }))
        .unwrap();
        let decoded = decode(&legacy_json).unwrap();
        assert_eq!(decoded.rules.len(), 1);
        assert_eq!(decoded.rules[0].auto_named, None);

        let mut v3 = decoded;
        v3.rules[0].auto_named = Some(true);
        v3.rules.push(SavedRule {
            name: "手动命名".into(),
            filter: tcp.clone(),
            visible: false,
            pin_to_status_bar: false,
            scope: RuleScope::Portable,
            auto_named: Some(false),
        });
        let roundtrip = decode(&encode(&v3).unwrap()).unwrap();
        assert_eq!(roundtrip, v3);
        assert_eq!(roundtrip.rules[0].auto_named, Some(true));
        assert_eq!(roundtrip.rules[1].auto_named, Some(false));

        let bad_auto_named = serde_json::to_vec(&json!({
            "schema": SCHEMA,
            "interface_scale": 110,
            "auto_apps": true,
            "auto_processes": true,
            "right_page": "filter",
            "inspector_embedded": false,
            "right_pane_ratio_milli": DEFAULT_RIGHT_PANE_RATIO_MILLI,
            "rules": [{
                "name": "TCP",
                "filter": codec::encode(&tcp),
                "visible": true,
                "recording": null,
                "auto_named": "yes"
            }]
        }))
        .unwrap();
        assert!(decode(&bad_auto_named).is_err());

        let unknown_extra_key = serde_json::to_vec(&json!({
            "schema": SCHEMA,
            "interface_scale": 110,
            "auto_apps": true,
            "auto_processes": true,
            "right_page": "filter",
            "inspector_embedded": false,
            "right_pane_ratio_milli": DEFAULT_RIGHT_PANE_RATIO_MILLI,
            "rules": [{
                "name": "TCP",
                "filter": codec::encode(&tcp),
                "visible": true,
                "recording": null,
                "unexpected": true
            }]
        }))
        .unwrap();
        assert!(decode(&unknown_extra_key).is_err());
    }

    #[test]
    fn auto_named_rules_allow_empty_name_and_detect_filter_derived_names() {
        let tcp = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let mut prefs = WorkbenchPreferences::default();
        prefs.rules.push(SavedRule {
            name: String::new(),
            filter: tcp.clone(),
            visible: true,
            pin_to_status_bar: true,
            scope: RuleScope::Portable,
            auto_named: Some(true),
        });
        let encoded = encode(&prefs).unwrap();
        assert_eq!(decode(&encoded).unwrap(), prefs);

        assert!(looks_like_filter_name("", &tcp));
        assert!(looks_like_filter_name("   ", &tcp));
        assert!(looks_like_filter_name(
            &crate::packet_filter_ui::filter_label(&tcp),
            &tcp
        ));
        assert!(looks_like_filter_name(
            &crate::packet_filter_ui::compact_filter_label(&tcp),
            &tcp
        ));
        assert!(looks_like_filter_name(
            &crate::packet_filter_ui::filter_label_localized(crate::i18n::Language::En, &tcp),
            &tcp
        ));
        assert!(looks_like_filter_name(
            &crate::packet_filter_ui::compact_filter_label_localized(
                crate::i18n::Language::En,
                &tcp
            ),
            &tcp
        ));
        assert!(!looks_like_filter_name("自定义业务轨", &tcp));

        prefs.rules[0].auto_named = Some(false);
        assert!(encode(&prefs).is_err());
        prefs.rules[0].auto_named = None;
        assert!(encode(&prefs).is_err());
    }

    #[test]
    fn saved_rule_pin_to_status_bar_defaults_true_and_roundtrips_false() {
        let tcp = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        let legacy_v3 = serde_json::to_vec(&json!({
            "schema": SCHEMA,
            "interface_scale": 110,
            "auto_apps": true,
            "auto_processes": true,
            "right_page": "filter",
            "inspector_embedded": false,
            "right_pane_ratio_milli": DEFAULT_RIGHT_PANE_RATIO_MILLI,
            "rules": [{
                "name": "TCP 盯盘",
                "filter": codec::encode(&tcp),
                "visible": true,
                "recording": null,
                "auto_named": false
            }]
        }))
        .unwrap();
        let decoded = decode(&legacy_v3).unwrap();
        assert_eq!(decoded.rules.len(), 1);
        assert!(
            decoded.rules[0].pin_to_status_bar,
            "existing v3 rules without pin_to_status_bar must default to true"
        );

        let mut prefs = decoded;
        prefs.rules[0].pin_to_status_bar = false;
        prefs.rules.push(SavedRule {
            name: "仅状态栏".into(),
            filter: tcp.clone(),
            visible: false,
            pin_to_status_bar: true,
            scope: RuleScope::Portable,
            auto_named: Some(false),
        });
        let encoded = encode(&prefs).unwrap();
        let raw: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(raw["rules"][0]["pin_to_status_bar"], json!(false));
        assert_eq!(raw["rules"][1]["pin_to_status_bar"], json!(true));
        let roundtrip = decode(&encoded).unwrap();
        assert_eq!(roundtrip, prefs);
        assert!(!roundtrip.rules[0].pin_to_status_bar);
        assert!(roundtrip.rules[1].pin_to_status_bar);

        let bad_pin = serde_json::to_vec(&json!({
            "schema": SCHEMA,
            "interface_scale": 110,
            "auto_apps": true,
            "auto_processes": true,
            "right_page": "filter",
            "inspector_embedded": false,
            "right_pane_ratio_milli": DEFAULT_RIGHT_PANE_RATIO_MILLI,
            "rules": [{
                "name": "TCP",
                "filter": codec::encode(&tcp),
                "visible": true,
                "recording": null,
                "pin_to_status_bar": "yes"
            }]
        }))
        .unwrap();
        assert!(decode(&bad_pin).is_err());
    }
}
