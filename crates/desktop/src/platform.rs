//! Operating-system capture and typography adapter. The shared UI uses decoded sessions.
use eframe::egui;

/// Validate the collection directory and the SFNT tables required by egui's font parser.
fn sfnt_face_valid(bytes: &[u8], index: u32) -> Option<()> {
    let u16_at = |bytes: &[u8], at: usize| {
        let array = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(u16::from_be_bytes(array))
    };
    let u32_at = |bytes: &[u8], at: usize| {
        let array = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_be_bytes(array))
    };
    let offset = if bytes.starts_with(b"ttcf") {
        let faces = u32_at(bytes, 8)?;
        if index >= faces {
            return None;
        }
        let entries_end = usize::try_from(faces)
            .ok()?
            .checked_mul(4)?
            .checked_add(12)?;
        let entry = usize::try_from(index)
            .ok()?
            .checked_mul(4)?
            .checked_add(12)?;
        let offset = usize::try_from(u32_at(bytes, entry)?).ok()?;
        if offset < entries_end {
            return None;
        }
        offset
    } else if index == 0 {
        0
    } else {
        return None;
    };
    let face = bytes.get(offset..)?;
    if !matches!(u32_at(face, 0)?, 0x00010000 | 0x74727565 | 0x4f54544f) {
        return None;
    }
    let count = usize::from(u16_at(face, 4)?);
    let mut head = false;
    let mut hhea = false;
    let mut maxp = false;
    for record in face.get(12..12 + 16 * count)?.chunks_exact(16) {
        let start = usize::try_from(u32_at(record, 8)?).ok()?;
        let len = usize::try_from(u32_at(record, 12)?).ok()?;
        let table = bytes.get(start..start.checked_add(len)?)?;
        match &record[..4] {
            b"head" => {
                head = len >= 54
                    && (16..=16_384).contains(&u16_at(table, 18)?)
                    && u16_at(table, 50)? <= 1;
            }
            b"hhea" => hhea = len >= 36,
            b"maxp" => {
                maxp =
                    matches!(u32_at(table, 0)?, 0x00005000 | 0x00010000) && u16_at(table, 4)? != 0;
            }
            _ => {}
        }
    }
    (head && hhea && maxp).then_some(())
}

const MAX_SYSTEM_FONT_BYTES: u64 = 256 * 1024 * 1024;

/// Load a known system font without copying its whole file into the process heap.
/// The mmap is intentionally process-lifetime because egui stores FontData with a
/// `'static` byte slice. Callers pass only fixed OS font paths, never user paths.
#[cfg(unix)]
fn system_font_data(path: &std::path::Path, index: u32) -> Result<Option<egui::FontData>, ()> {
    use std::{fs::File, os::fd::AsRawFd};

    let file = File::open(path).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    let length = usize::try_from(metadata.len()).map_err(|_| ())?;
    if !metadata.file_type().is_file() || length == 0 || metadata.len() > MAX_SYSTEM_FONT_BYTES {
        return Err(());
    }

    // SAFETY: the path is a fixed, read-only system font; accepted mappings
    // remain live as long as egui's required static font bytes.
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        return Ok(None);
    }
    let bytes = unsafe { std::slice::from_raw_parts(mapped.cast::<u8>(), length) };
    if sfnt_face_valid(bytes, index).is_none() {
        // SAFETY: this mapping was just created and has no retained references.
        unsafe { libc::munmap(mapped, length) };
        return Err(());
    }
    let mut data = egui::FontData::from_static(bytes);
    data.index = index;
    Ok(Some(data))
}

pub(crate) fn load_system_font(path: impl AsRef<std::path::Path>, index: u32) -> Option<egui::FontData> {
    let path = path.as_ref();
    #[cfg(unix)]
    if let Some(data) = system_font_data(path, index).ok()? {
        return Some(data);
    }
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_SYSTEM_FONT_BYTES
    {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    sfnt_face_valid(&bytes, index)?;
    let mut data = egui::FontData::from_owned(bytes);
    data.index = index;
    Some(data)
}

/// Ordered Windows system CJK fonts containing BMP Chinese (`U+4E00..U+9FFF`).
/// Deliberately excludes `simsunb.ttf` (SimSun-ExtB, CJK Extension B only), which is
/// preinstalled on English Windows and would shadow fallback to bundled DroidSansFallbackFull.
#[cfg(any(target_os = "windows", test))]
pub(crate) const WINDOWS_CJK_FONT_CANDIDATES: &[(&str, u32)] = &[
    ("msyh.ttc", 0),
    ("msyh.ttf", 0),
    ("msyhl.ttc", 0),
    ("deng.ttf", 0),
    ("simsun.ttc", 0),
];

#[cfg(any(windows, target_os = "linux", test))]
fn extract_largest_ico_png(ico: &[u8]) -> Option<&[u8]> {
    if ico.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let kind = u16::from_le_bytes([ico[2], ico[3]]);
    let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
    if reserved != 0 || kind != 1 || count == 0 {
        return None;
    }
    let mut best: Option<(u32, &[u8])> = None;
    for i in 0..count {
        let entry_offset = 6usize.checked_add(i.checked_mul(16)?)?;
        let entry = ico.get(entry_offset..entry_offset.checked_add(16)?)?;
        let width = if entry[0] == 0 {
            256u32
        } else {
            u32::from(entry[0])
        };
        let height = if entry[1] == 0 {
            256u32
        } else {
            u32::from(entry[1])
        };
        let size = usize::try_from(u32::from_le_bytes(entry[8..12].try_into().ok()?)).ok()?;
        let offset = usize::try_from(u32::from_le_bytes(entry[12..16].try_into().ok()?)).ok()?;
        let payload = ico.get(offset..offset.checked_add(size)?)?;
        if payload.starts_with(b"\x89PNG\r\n\x1a\n") {
            let area = width.saturating_mul(height);
            if best.is_none_or(|(best_area, _)| area > best_area) {
                best = Some((area, payload));
            }
        }
    }
    best.map(|(_, bytes)| bytes)
}

/// Decode the highest-resolution PNG entry from the embedded `.ico` asset so
/// eframe/winit set the matching title bar, taskbar, and switcher icon on
/// Windows and Linux.
#[cfg(any(windows, target_os = "linux", test))]
#[cfg_attr(any(windows, target_os = "linux"), allow(dead_code))]
pub fn window_icon() -> Option<egui::IconData> {
    const ICO: &[u8] = include_bytes!("../assets/ProtocolAnalyzer.ico");
    let png = extract_largest_ico_png(ICO)?;
    eframe::icon_data::from_png_bytes(png).ok()
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn windows_fonts_dir(windir: Option<std::ffi::OsString>) -> std::path::PathBuf {
    let base = windir
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    base.join("Fonts")
}

#[cfg(any(target_os = "windows", test))]
fn reconcile_windows_selection_before_pktmon(
    interfaces: &[String],
    selected: &mut String,
    pktmon_in_flight: bool,
) {
    let keep_pending_pktmon = pktmon_in_flight && selected.starts_with("pktmon:");
    if !keep_pending_pktmon && (selected.is_empty() || !interfaces.contains(selected)) {
        *selected = interfaces.first().cloned().unwrap_or_default();
    }
}

#[cfg(any(target_os = "windows", test))]
fn merge_discovered_interfaces(
    interfaces: &mut Vec<String>,
    selected: &mut String,
    discovered: Vec<String>,
) {
    for entry in discovered {
        if !interfaces.iter().any(|existing| existing == &entry) {
            interfaces.push(entry);
        }
    }
    if selected.is_empty() || !interfaces.contains(selected) {
        *selected = interfaces.first().cloned().unwrap_or_default();
    }
}
#[cfg(target_os = "macos")]
#[path = "platform_pktap.rs"]
pub(super) mod pktap;

pub(super) fn configure_fonts(
    cc: &eframe::CreationContext<'_>,
    style: &mut egui::Style,
) -> egui::FontFamily {
    let heading_family = egui::FontFamily::Proportional;
    #[cfg(target_os = "macos")]
    {
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            crate::theme::NUMERALS.into(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../assets/source-serif-4/SourceSerif4-Regular.ttf"
            ))),
        );
        let mut fallback = vec![crate::theme::NUMERALS.into()];
        let cjk = [
            ("/System/Library/Fonts/Supplemental/Songti.ttc", 6), // STSongti-SC-Regular
            ("/System/Library/Fonts/STHeiti Medium.ttc", 0),
        ]
        .into_iter()
        .find_map(|(path, index)| load_system_font(path, index));
        if let Some(data) = cjk {
            fonts
                .font_data
                .insert("mac-serif-cjk".into(), std::sync::Arc::new(data));
            fallback.push("mac-serif-cjk".into());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("mac-serif-cjk".into());
        }
        let has_mac_symbol =
            if let Some(data) = load_system_font("/System/Library/Fonts/Apple Symbols.ttf", 0) {
                fonts
                    .font_data
                    .insert("mac-symbol".into(), std::sync::Arc::new(data));
                true
            } else {
                false
            };
        let has_mac_dingbats =
            if let Some(data) = load_system_font("/System/Library/Fonts/ZapfDingbats.ttf", 0) {
                fonts
                    .font_data
                    .insert("mac-dingbats".into(), std::sync::Arc::new(data));
                true
            } else {
                false
            };
        if let Some(default) = fonts.families.get(&egui::FontFamily::Proportional) {
            fallback.extend(
                default
                    .iter()
                    .filter(|name| {
                        *name != crate::theme::NUMERALS
                            && *name != "mac-serif-cjk"
                            && *name != "mac-symbol"
                            && *name != "mac-dingbats"
                    })
                    .cloned(),
            );
        }
        if has_mac_symbol {
            fallback.push("mac-symbol".into());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("mac-symbol".into());
        }
        if has_mac_dingbats {
            fallback.push("mac-dingbats".into());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("mac-dingbats".into());
        }
        fonts
            .families
            .insert(egui::FontFamily::Proportional, fallback);
        crate::theme::attach_numeric_fallbacks(&mut fonts);
        style.text_styles.insert(
            egui::TextStyle::Heading,
            egui::FontId::new(21.0, heading_family.clone()),
        );
        cc.egui_ctx.set_fonts(fonts);
    }
    #[cfg(target_os = "linux")]
    {
        // Share embedded Source Serif 4 across platforms, backed by mmap-loaded
        // system CJK faces across Ubuntu/Debian, Fedora, Arch, openSUSE, and NixOS.
        let cjk_serif_candidates = [
            // Ubuntu / Debian
            ("/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc", 2),
            (
                "/usr/share/fonts/opentype/noto/NotoSerifCJKsc-Regular.otf",
                0,
            ),
            // Fedora / RHEL
            (
                "/usr/share/fonts/google-noto-serif-cjk-fonts/NotoSerifCJK-Regular.ttc",
                2,
            ),
            (
                "/usr/share/fonts/google-noto-serif-cjk-vf-fonts/NotoSerifCJK-VF.ttf.ttc",
                2,
            ),
            (
                "/usr/share/fonts/google-noto-cjk/NotoSerifCJK-Regular.ttc",
                2,
            ),
            // Arch Linux
            ("/usr/share/fonts/noto-cjk/NotoSerifCJK-Regular.ttc", 2),
            // openSUSE
            ("/usr/share/fonts/truetype/NotoSerifCJK-Regular.ttc", 2),
            ("/usr/share/fonts/noto/NotoSerifCJK-Regular.ttc", 2),
            // NixOS
            (
                "/run/current-system/sw/share/X11/fonts/NotoSerifCJK-Regular.ttc",
                2,
            ),
            (
                "/run/current-system/sw/share/fonts/opentype/noto-cjk/NotoSerifCJK-Regular.ttc",
                2,
            ),
            (
                "/run/current-system/sw/share/fonts/noto-cjk/NotoSerifCJK-Regular.ttc",
                2,
            ),
        ];
        let cjk_candidates = [
            // Ubuntu / Debian
            ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),
            (
                "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
                0,
            ),
            ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
            ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
            ("/usr/share/fonts/truetype/arphic/uming.ttc", 0),
            // Fedora / RHEL
            (
                "/usr/share/fonts/google-noto-sans-cjk-fonts/NotoSansCJK-Regular.ttc",
                2,
            ),
            (
                "/usr/share/fonts/google-noto-sans-cjk-vf-fonts/NotoSansCJK-VF.ttf.ttc",
                2,
            ),
            (
                "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
                2,
            ),
            (
                "/usr/share/fonts/google-noto-cjk/NotoSansCJKsc-Regular.otf",
                0,
            ),
            // Arch Linux
            ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 2),
            // openSUSE
            ("/usr/share/fonts/truetype/NotoSansCJK-Regular.ttc", 2),
            ("/usr/share/fonts/noto/NotoSansCJK-Regular.ttc", 2),
            // NixOS
            (
                "/run/current-system/sw/share/X11/fonts/NotoSansCJK-Regular.ttc",
                2,
            ),
            (
                "/run/current-system/sw/share/fonts/opentype/noto-cjk/NotoSansCJK-Regular.ttc",
                2,
            ),
            (
                "/run/current-system/sw/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                2,
            ),
        ];
        let cjk_serif = cjk_serif_candidates
            .iter()
            .find_map(|(path, index)| load_system_font(path, *index));
        let cjk = cjk_candidates
            .iter()
            .find_map(|(path, index)| load_system_font(path, *index));

        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            crate::theme::NUMERALS.into(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../assets/source-serif-4/SourceSerif4-Regular.ttf"
            ))),
        );
        let mut proportional = vec![crate::theme::NUMERALS.into()];
        let mut has_cjk_serif = false;
        let mut has_cjk_sans = false;
        if let Some(data) = cjk_serif {
            fonts
                .font_data
                .insert("linux-serif-cjk".into(), std::sync::Arc::new(data));
            proportional.push("linux-serif-cjk".into());
            has_cjk_serif = true;
        }
        if let Some(data) = cjk {
            fonts
                .font_data
                .insert("linux-cjk".into(), std::sync::Arc::new(data));
            proportional.push("linux-cjk".into());
            has_cjk_sans = true;
        }
        // Attach whichever CJK font loaded (`cjk` preferred, or `cjk_serif`) to Monospace.
        if has_cjk_sans {
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("linux-cjk".into());
        }
        if has_cjk_serif {
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("linux-serif-cjk".into());
        }
        if let Some(default) = fonts.families.get(&egui::FontFamily::Proportional) {
            proportional.extend(
                default
                    .iter()
                    .filter(|name| {
                        *name != crate::theme::NUMERALS
                            && *name != "linux-serif-cjk"
                            && *name != "linux-cjk"
                    })
                    .cloned(),
            );
        }
        fonts
            .families
            .insert(egui::FontFamily::Proportional, proportional);
        crate::theme::attach_numeric_fallbacks(&mut fonts);
        style.text_styles.insert(
            egui::TextStyle::Heading,
            egui::FontId::new(21.0, heading_family.clone()),
        );
        cc.egui_ctx.set_fonts(fonts);
    }
    #[cfg(target_os = "windows")]
    {
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            crate::theme::NUMERALS.into(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../assets/source-serif-4/SourceSerif4-Regular.ttf"
            ))),
        );
        let fonts_dir = windows_fonts_dir(std::env::var_os("WINDIR"));
        // Keep the dedicated numeral face for data. Use the system UI face for
        // control labels so the workbench and notification panel share metrics.
        let mut proportional = Vec::new();
        if let Some(face) = load_system_font(fonts_dir.join("segoeui.ttf"), 0) {
            fonts.font_data.insert("windows-ui".into(), std::sync::Arc::new(face));
            proportional.push("windows-ui".into());
        }
        proportional.push(crate::theme::NUMERALS.into());
        // Prefer Microsoft YaHei / DengXian (crisp ClearType on HiDPI) before legacy SimSun.
        // Windows language packs are optional. Do not ask the user to
        // install fonts, or leave native controls as rows of empty boxes.
        let cjk = WINDOWS_CJK_FONT_CANDIDATES
            .iter()
            .copied()
            .find_map(|(file, index)| load_system_font(fonts_dir.join(file), index))
            .unwrap_or_else(|| {
                egui::FontData::from_static(include_bytes!(
                    "../assets/droid/DroidSansFallbackFull.ttf"
                ))
            })
            .tweak(egui::FontTweak {
                y_offset_factor: -0.03,
                ..Default::default()
            });
        fonts
            .font_data
            .insert("windows-cjk".into(), std::sync::Arc::new(cjk));
        proportional.push("windows-cjk".into());
        fonts.families.entry(egui::FontFamily::Monospace).or_default().push("windows-cjk".into());
        let has_symbol = if let Some(data) = load_system_font(fonts_dir.join("seguisym.ttf"), 0) {
            fonts
                .font_data
                .insert("windows-symbol".into(), std::sync::Arc::new(data));
            proportional.push("windows-symbol".into());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("windows-symbol".into());
            true
        } else {
            false
        };
        if let Some(default) = fonts.families.get(&egui::FontFamily::Proportional) {
            proportional.extend(
                default
                    .iter()
                    .filter(|name| {
                        *name != crate::theme::NUMERALS
                            && *name != "windows-cjk"
                            && (!has_symbol || *name != "windows-symbol")
                    })
                    .cloned(),
            );
        }
        fonts
            .families
            .insert(egui::FontFamily::Proportional, proportional);
        crate::theme::attach_numeric_fallbacks(&mut fonts);
        style.text_styles.insert(
            egui::TextStyle::Heading,
            egui::FontId::new(21.0, heading_family.clone()),
        );
        cc.egui_ctx.set_fonts(fonts);
    }
    let _ = (cc, style);
    heading_family
}

/// Portable capabilities and events; no UI or session state crosses this boundary.
pub(super) struct CaptureController {
    #[cfg(target_os="macos")]
    pub(crate) companion:Option<crate::resident::Client>,
    pub interfaces: Vec<String>,
    pub interface: String,
    pub filter: String,
    pub permission_denied: bool,
    pub permission_banner_dismissed: bool,
    /// Include process attribution where the platform supports it.
    pub process_capture: bool,
    #[cfg(target_os = "macos")]
    live: Option<LiveRun>,
    #[cfg(target_os = "macos")]
    pktap: Option<pktap::Run>,
    #[cfg(target_os = "macos")]
    pktap_start_cancelled: bool,
    #[cfg(target_os = "linux")]
    live: Option<LinuxLiveRun>,
    #[cfg(target_os = "windows")]
    windows_run: Option<WindowsRun>,
    #[cfg(target_os = "windows")]
    pktmon_enum_rx: Option<std::sync::mpsc::Receiver<Vec<String>>>,
}
impl Default for CaptureController {
    fn default() -> Self {
        Self {
            #[cfg(target_os="macos")]
            companion:None,
            interfaces: Vec::new(),
            interface: String::new(),
            filter: String::new(),
            permission_denied: false,
            permission_banner_dismissed: false,
            process_capture: true,
            #[cfg(target_os = "macos")]
            live: None,
            #[cfg(target_os = "macos")]
            pktap: None,
            #[cfg(target_os = "macos")]
            pktap_start_cancelled: false,
            #[cfg(target_os = "linux")]
            live: None,
            #[cfg(target_os = "windows")]
            windows_run: None,
            #[cfg(target_os = "windows")]
            pktmon_enum_rx: None,
        }
    }
}
#[cfg(target_os = "macos")]
struct LiveRun {
    capture: protocol_analyzer_core::macos::MacCapture,
    count: usize,
    authorized: bool,
    stopping: bool,
}
#[cfg(target_os = "linux")]
struct LinuxLiveRun {
    capture: protocol_analyzer_core::linux::LinuxCapture,
    count: usize,
    stopping: bool,
}
#[cfg(target_os = "windows")]
struct WindowsRun {
    capture: protocol_analyzer_core::windows::WindowsLiveCapture,
    count: usize,
    stopping:bool,
    ethernet:bool,
}

#[cfg(any(target_os = "windows", test))]
fn windows_observation_note(stats: protocol_analyzer_core::windows::Stats) -> Option<String> {
    (stats.stream_missed != 0 || stats.rejected != 0).then(|| {
        if crate::theme::thread_language().is_en() {
            format!(
                "Live stream reported {} missed frames and {} undecodable Ethernet records",
                stats.stream_missed, stats.rejected
            )
        } else {
            format!(
                "实时流报告遗漏 {} 帧，另有 {} 条记录无法按以太网解读",
                stats.stream_missed, stats.rejected
            )
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CapturePhase {
    Idle,
    Starting,
    Capturing,
    Stopping,
}
impl CapturePhase {
    pub fn active(self) -> bool {
        self != Self::Idle
    }
    pub fn button_localized(self, lang: crate::i18n::Language) -> &'static str {
        match self {
            Self::Idle => crate::i18n::t(lang, "Start Capture", "开始采集"),
            Self::Starting => crate::i18n::t(lang, "Cancel", "取消"),
            Self::Capturing => crate::i18n::t(lang, "Stop", "停止"),
            Self::Stopping => crate::i18n::t(lang, "Stopping…", "正在停止…"),
        }
    }
    #[cfg(target_os = "macos")]
    pub(super) fn from_pktap(stopping: bool, ready: bool) -> Self {
        if stopping {
            Self::Stopping
        } else if ready {
            Self::Capturing
        } else {
            Self::Starting
        }
    }
}
pub(super) struct CaptureCapabilities {
    pub available: bool,
    pub active: bool,
}
pub(super) enum CaptureEvent {
    #[cfg(target_os = "macos")]
    CommittedPaged {
        recording: std::sync::Arc<crate::local_viewport::ActiveRecording>,
        window: crate::local_viewport::ActiveWindow,
    },
    #[cfg(target_os = "macos")]
    FinishedPaged {
        source: crate::remote::feed::SourceId,
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: Option<u64>,
    },
    #[cfg(any(target_os = "macos", test))]
    Batch {
        source: protocol_analyzer_core::SourceMetadata,
        observations: Vec<protocol_analyzer_core::Observation>,
    },
    Finished {
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: protocol_analyzer_core::Knowledge<u64>,
        queue_dropped: u64,
    },
    BatchWithEvidence {
        source: protocol_analyzer_core::SourceMetadata,
        frames: Vec<protocol_analyzer_core::ObservedFrame>,
    },
    #[cfg(any(target_os = "macos", target_os = "windows", test))]
    #[cfg_attr(windows, allow(dead_code))]
    FinishedRecording {
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: protocol_analyzer_core::Knowledge<u64>,
        queue_dropped: u64,
        recording: Result<Option<std::fs::File>, String>,
    },
    Status(String),
}

impl CaptureController {
    /// A menu-owned capture wakes egui on a new snapshot, completion, and
    /// transport closure. Direct platform readers still need a poll timer.
    pub fn wakes_viewer(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.live.is_none() && self.pktap.is_none() {
            return self.companion.as_ref().is_some_and(|c| c.phase().active());
        }
        false
    }

    pub fn phase(&self) -> CapturePhase {
        #[cfg(target_os = "macos")]
        {
            use protocol_analyzer_core::macos::State;
            if let Some(client)=&self.companion {let phase=client.phase();if phase.active(){return phase}}
            if let Some(run) = &self.pktap {
                return CapturePhase::from_pktap(run.stopping, run.ready());
            }
            if let Some(live) = &self.live {
                return if live.stopping {
                    CapturePhase::Stopping
                } else {
                    match live.capture.state() {
                        State::Starting => CapturePhase::Starting,
                        State::Running => CapturePhase::Capturing,
                        State::Stopping | State::Finished(_) => CapturePhase::Stopping,
                    }
                };
            }
        }
        #[cfg(target_os = "linux")]
        {
            use protocol_analyzer_core::linux::State;
            if let Some(live) = &self.live {
                return if live.stopping {
                    CapturePhase::Stopping
                } else {
                    match live.capture.state() {
                        State::Starting => CapturePhase::Starting,
                        State::Running => CapturePhase::Capturing,
                        State::Stopping | State::Finished(_) => CapturePhase::Stopping,
                    }
                };
            }
        }
        #[cfg(target_os = "windows")]
        {
            use protocol_analyzer_core::windows::State;
            if let Some(run) = &self.windows_run {
                return if run.stopping {CapturePhase::Stopping} else {
                    match run.capture.state(){
                        State::Starting=>CapturePhase::Starting,
                        State::Running=>CapturePhase::Capturing,
                        State::Stopping|State::Finished(_)=>CapturePhase::Stopping,
                    }
                };
            }
        }
        CapturePhase::Idle
    }
    pub fn capabilities(&self) -> CaptureCapabilities {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            CaptureCapabilities {
                available: true,
                active: self.phase().active(),
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            CaptureCapabilities {
                available: false,
                active: false,
            }
        }
    }
    pub fn refresh(&mut self) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            self.interfaces =
                protocol_analyzer_core::macos::list_interfaces().map_err(|e| e.to_string())?;
            if !self.interfaces.contains(&self.interface) {
                self.interface = self.interfaces.first().cloned().unwrap_or_default();
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let interfaces = protocol_analyzer_core::linux::list_interfaces()?;
            let preferred = interfaces.iter().find(|iface| {
                iface.supported
                    && iface.name != "lo"
                    && iface.hardware_type != Some(772) // ARPHRD_LOOPBACK
                    && iface.state.as_deref() == Some("up")
            });
            self.interfaces = interfaces
                .iter()
                .filter(|iface| iface.supported)
                .map(|iface| iface.name.clone())
                .collect();
            if !self.interfaces.contains(&self.interface) {
                self.interface = preferred
                    .map(|iface| iface.name.clone())
                    .or_else(|| self.interfaces.first().cloned())
                    .unwrap_or_default();
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            use protocol_analyzer_core::windows::{
                list_pktmon_components, list_raw_interfaces, WindowsBackendKind, WindowsInterface,
            };

            let raw_result = list_raw_interfaces();
            self.interfaces = match &raw_result {
                Ok(list) => list.iter().map(WindowsInterface::display_entry).collect(),
                Err(_) => Vec::new(),
            };

            // Network adapter enumeration may block in the OS. Keep the UI responsive
            // and never spawn overlapping discovery threads on repeated refreshes.
            let mut spawn_err_opt = None;
            if self.pktmon_enum_rx.is_none() {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                match std::thread::Builder::new()
                    .name("windows-pktmon-enum".into())
                    .spawn(move || {
                        let entries = match list_pktmon_components() {
                            Ok(components) => components
                                .into_iter()
                                .map(|comp| {
                                    WindowsInterface {
                                        id: format!("pktmon:{}", comp.id),
                                        backend: WindowsBackendKind::Pktmon,
                                        name: format!("{} [以太网实时]", comp.name),
                                        mac: (!comp.mac.is_empty()).then_some(comp.mac),
                                    }
                                    .display_entry()
                                })
                                .collect(),
                            Err(_) => Vec::new(),
                        };
                        let _ = tx.send(entries);
                    }) {
                    Ok(_) => {
                        self.pktmon_enum_rx = Some(rx);
                    }
                    Err(spawn_err) => {
                        spawn_err_opt = Some(spawn_err);
                    }
                }
            }

            reconcile_windows_selection_before_pktmon(
                &self.interfaces,
                &mut self.interface,
                self.pktmon_enum_rx.is_some(),
            );

            if let Some(spawn_err) = spawn_err_opt {
                if self.interfaces.is_empty() {
                    return Err(raw_result
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| spawn_err.to_string()));
                }
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Err(crate::i18n::t(
                crate::theme::thread_language(),
                "Live capture is not supported on this platform",
                "此平台暂不支持实时采集",
            )
            .into())
        }
    }
    /// Poll background interface discovery (e.g. Windows `pktmon` enumeration)
    /// and merge discovered adapters into `self.interfaces`. Returns `true`
    /// while discovery is still in flight.
    pub fn poll_interface_discovery(&mut self) -> bool {
        #[cfg(target_os = "windows")]
        {
            if let Some(rx) = &self.pktmon_enum_rx {
                match rx.try_recv() {
                    Ok(entries) => {
                        merge_discovered_interfaces(
                            &mut self.interfaces,
                            &mut self.interface,
                            entries,
                        );
                        self.pktmon_enum_rx = None;
                        return false;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => return true,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.pktmon_enum_rx = None;
                        reconcile_windows_selection_before_pktmon(
                            &self.interfaces,
                            &mut self.interface,
                            false,
                        );
                        return false;
                    }
                }
            }
        }
        false
    }
    pub fn start(&mut self, authorized: bool) -> Result<String, String> {
        let lang = crate::theme::thread_language();
        #[cfg(target_os = "macos")]
        {
            use protocol_analyzer_core::macos::{ErrorKind, MacCapture};
            if self.capabilities().active {
                return Err(
                    crate::i18n::t(lang, "Capture is already running", "采集正在进行").into(),
                );
            }
            if !authorized {
                self.permission_denied = false;
            }
            let result = if authorized {
                MacCapture::start_authorized(&self.interface, &self.filter)
            } else {
                MacCapture::start(&self.interface, &self.filter)
            };
            match result {
                Ok(capture) => {
                    self.live = Some(LiveRun {
                        capture,
                        count: 0,
                        authorized,
                        stopping: false,
                    });
                    Ok(if authorized {
                        crate::i18n::t(
                            lang,
                            "Waiting for system authorization (cancellable)",
                            "正在等待系统认证，可取消",
                        )
                    } else {
                        crate::i18n::t(lang, "Starting capture", "正在启动采集")
                    }
                    .into())
                }
                Err(e) => {
                    self.permission_denied = authorized || e.kind == ErrorKind::PermissionDenied;
                    Err(if lang.is_en() {
                        format!(
                            "Unable to start capture: {e}. You can open a PCAP file; administrator privileges are not requested automatically."
                        )
                    } else {
                        format!(
                            "无法启动采集：{e}。可打开 PCAP 文件；不会自动申请管理员权限。"
                        )
                    })
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = authorized;
            use protocol_analyzer_core::linux::{ErrorKind, LinuxCapture};
            if self.capabilities().active {
                return Err(
                    crate::i18n::t(lang, "Capture is already running", "采集正在进行").into(),
                );
            }
            self.permission_denied = false;
            match LinuxCapture::start_with_process_attribution(
                &self.interface,
                &self.filter,
                self.process_capture,
            ) {
                Ok(capture) => {
                    self.live = Some(LinuxLiveRun {
                        capture,
                        count: 0,
                        stopping: false,
                    });
                    Ok(crate::i18n::t(
                        lang,
                        "Capturing (Linux AF_PACKET)",
                        "正在采集（Linux AF_PACKET）",
                    )
                    .into())
                }
                Err(e) => {
                    self.permission_denied = e.kind == ErrorKind::PermissionDenied;
                    Err(if lang.is_en() {
                        format!("Unable to start capture: {e}")
                    } else {
                        format!("无法启动采集：{e}")
                    })
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            let _ = authorized;
            use protocol_analyzer_core::windows::{
                windows_parse::{
                    extract_interface_id, parse_windows_interface_id, WindowsInterfaceId,
                },
                ErrorKind, WindowsLiveCapture,
            };
            if self.capabilities().active {
                return Err(
                    crate::i18n::t(lang, "Capture is already running", "采集正在进行").into(),
                );
            }
            self.permission_denied = false;
            let raw_id = extract_interface_id(&self.interface);
            let parsed = parse_windows_interface_id(raw_id)?;
            let ethernet = matches!(parsed, WindowsInterfaceId::Pktmon(_));
            let capture = WindowsLiveCapture::start_interface(
                parsed,
                &self.filter,
                self.process_capture,
            )
            .map_err(|e| {
                self.permission_denied = e.kind == ErrorKind::PermissionDenied;
                e.to_string()
            })?;
            self.windows_run = Some(WindowsRun {
                capture,
                count: 0,
                stopping: false,
                ethernet,
            });
            Ok(if ethernet {
                crate::i18n::t(lang, "Opening Ethernet live stream", "正在打开以太网实时流")
            } else {
                crate::i18n::t(lang, "Capturing IPv4 packets", "正在采集 IPv4 报文")
            }
            .to_owned())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = authorized;
            Err(crate::i18n::t(
                lang,
                "Live capture is not supported on this platform",
                "此平台暂不支持实时采集",
            )
            .into())
        }
    }
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn start_pktap(&mut self) -> Result<String, String> {
        #[cfg(target_os = "macos")]
        {
            self.start_pktap_temporary(false)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(crate::i18n::t(
                crate::theme::thread_language(),
                "Per-process capture is not supported on this platform",
                "此平台暂不支持按进程采集",
            )
            .into())
        }
    }
    #[cfg(target_os = "macos")]
    pub(super) fn start_pktap_temporary(&mut self, bounded: bool) -> Result<String, String> {
        let lang = crate::theme::thread_language();
        if self.capabilities().active {
            return Err(crate::i18n::t(lang, "Capture is already running", "采集正在进行").into());
        }
        if bounded {
            if let Some(client) = self.companion.as_mut() {
                return client.start(self.interface.clone(), self.filter.clone());
            }
        }
        self.pktap_start_cancelled = false;
        self.pktap = Some(if bounded {
            pktap::Run::start_bounded(&self.interface, &self.filter, &self.interfaces)?
        } else {
            pktap::Run::start(&self.interface, &self.filter, &self.interfaces)?
        });
        Ok(crate::i18n::t(
            lang,
            "Starting capture (system authorization may be required)",
            "正在启动采集，可能需要系统授权",
        )
        .into())
    }
    #[cfg(target_os = "macos")]
    pub(super) fn paged_source(&self) -> Option<crate::remote::feed::SourceId> {
        self.pktap.as_ref()?.paged_source().cloned()
    }
    #[cfg(target_os = "macos")]
    pub(super) fn start_library_paged(
        &mut self,
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<String, String> {
        let lang = crate::theme::thread_language();
        if self.capabilities().active {
            return Err(crate::i18n::t(lang, "Capture is already running", "采集正在进行").into());
        }
        self.pktap_start_cancelled = false;
        self.pktap = Some(pktap::Run::start_library(
            &self.interface,
            &self.filter,
            &self.interfaces,
            reserved,
        )?);
        Ok(crate::i18n::t(
            lang,
            "Starting capture (system authorization may be required)",
            "正在启动采集，可能需要系统授权",
        )
        .into())
    }

    /// Reserve the user-owned staging directory before invoking the capture
    /// backend or its authorization flow. Errors after reservation retain the
    /// directory and report its path; no alternate destination is selected.
    #[cfg(target_os = "macos")]
    pub fn start_managed(
        &mut self,
        config: &crate::recording_staging::RecordingStorageConfig,
    ) -> Result<(crate::recording_staging::ReservedCapture, String), String> {
        use crate::recording_staging::ManagedCaptureKind;
        let lang = crate::theme::thread_language();
        let kind = if self.process_capture {
            ManagedCaptureKind::Pktap
        } else {
            ManagedCaptureKind::Bpf
        };
        let reserved = config.reserve(kind).map_err(|e| {
            if lang.is_en() {
                format!("Unable to create recording directory: {e}")
            } else {
                format!("无法创建录制目录：{e}")
            }
        })?;
        let result = if self.process_capture {
            self.start_pktap_managed(&reserved)
        } else {
            self.start(true)
        };
        match result {
            Ok(status) => Ok((reserved, status)),
            Err(error) => Err(if lang.is_en() {
                format!(
                    "{error}; incomplete recording retained at {}",
                    reserved.directory.display()
                )
            } else {
                format!(
                    "{error}；未完成录制保留在 {}",
                    reserved.directory.display()
                )
            }),
        }
    }
    #[cfg(target_os = "macos")]
    pub fn start_pktap_managed(
        &mut self,
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<String, String> {
        let lang = crate::theme::thread_language();
        if self.capabilities().active {
            return Err(crate::i18n::t(lang, "Capture is already running", "采集正在进行").into());
        }
        self.pktap_start_cancelled = false;
        self.pktap = Some(pktap::Run::start_managed(
            &self.interface,
            &self.filter,
            &self.interfaces,
            reserved,
        )?);
        Ok(crate::i18n::t(
            lang,
            "Starting capture (system authorization may be required)",
            "正在启动采集，可能需要系统授权",
        )
        .into())
    }
    #[cfg(target_os = "linux")]
    pub fn start_managed(
        &mut self,
        config: &crate::recording_staging::RecordingStorageConfig,
    ) -> Result<(crate::recording_staging::ReservedCapture, String), String> {
        use crate::recording_staging::ManagedCaptureKind;
        let lang = crate::theme::thread_language();
        let reserved = config.reserve(ManagedCaptureKind::Bpf).map_err(|e| {
            if lang.is_en() {
                format!("Unable to create recording directory: {e}")
            } else {
                format!("无法创建录制目录：{e}")
            }
        })?;
        match self.start(false) {
            Ok(status) => Ok((reserved, status)),
            Err(error) => Err(if lang.is_en() {
                format!(
                    "{error}; incomplete recording retained at {}",
                    reserved.directory.display()
                )
            } else {
                format!(
                    "{error}；未完成录制保留在 {}",
                    reserved.directory.display()
                )
            }),
        }
    }
    pub fn stop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            if let Some(client)=self.companion.as_mut().filter(|v|v.phase().active()){
                if let Err(e)=client.stop(false){eprintln!("{e}");}
                return;
            }
            if let Some(live) = &mut self.live {
                live.stopping = true;
                live.capture.stop();
            }
            if let Some(run) = &mut self.pktap {
                self.pktap_start_cancelled = !run.ready();
                run.stop();
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(live) = &mut self.live {
                live.stopping = true;
                live.capture.stop();
            }
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(run) = &mut self.windows_run {
                run.stopping=true;
                run.capture.stop();
            }
        }
    }

    pub fn poll(&mut self) -> Vec<CaptureEvent> {
        #[cfg(target_os = "macos")]
        {
            use protocol_analyzer_core::macos::{ErrorKind, Outcome, State};
            use protocol_analyzer_core::{Knowledge, StopReason};
            let lang = crate::theme::thread_language();
            let phase = self.phase();
            if let Some(run) = &mut self.pktap {
                let (frames, finished, dropped) = run.poll();
                let mut events = Vec::new();
                if let Some(source) = run.paged_source().cloned() {
                    let reason = finished.map(|result| {
                        if self.pktap_start_cancelled {
                            StopReason::Failed(
                                crate::i18n::t(
                                    lang,
                                    "System authorization or capture startup was cancelled",
                                    "已取消系统授权或采集启动",
                                )
                                .into(),
                            )
                        } else {
                            match result {
                                Ok(()) if run.stopping => StopReason::UserStopped,
                                Ok(()) => StopReason::Completed,
                                Err(error) => StopReason::Failed(error),
                            }
                        }
                    });
                    if let Some(update) = run.paged_event(reason.as_ref()) {
                        events.push(update);
                    }
                    if let Some(reason) = reason {
                        events.push(CaptureEvent::FinishedPaged {
                            source,
                            reason,
                            kernel_dropped: run.kernel_dropped(),
                        });
                        self.pktap = None;
                    } else if events.is_empty() && run.count == 0 {
                        events.push(CaptureEvent::Status(
                            match phase {
                                CapturePhase::Starting => crate::i18n::t(
                                    lang,
                                    "Waiting for system authorization or capture startup",
                                    "等待系统授权或采集启动",
                                ),
                                CapturePhase::Capturing => crate::i18n::t(
                                    lang,
                                    "Capturing, waiting for first packet",
                                    "采集中，等待第一条报文",
                                ),
                                CapturePhase::Stopping => {
                                    crate::i18n::t(lang, "Stopping", "正在停止")
                                }
                                CapturePhase::Idle => unreachable!(),
                            }
                            .into(),
                        ));
                    }
                    return events;
                }
                if !frames.is_empty() {
                    events.push(CaptureEvent::BatchWithEvidence {
                        source: run.source.clone(),
                        frames,
                    });
                }
                let phase_label = match phase {
                    CapturePhase::Stopping => crate::i18n::t(lang, "Stopping", "正在停止"),
                    CapturePhase::Starting => crate::i18n::t(
                        lang,
                        "Waiting for system authorization or capture startup",
                        "等待系统授权或采集启动",
                    ),
                    CapturePhase::Capturing => crate::i18n::t(lang, "Capturing", "采集中"),
                    CapturePhase::Idle => unreachable!(),
                };
                events.push(CaptureEvent::Status(if lang.is_en() {
                    format!(
                        "{phase_label} | {} frames | queue dropped {} | kernel dropped unknown",
                        run.count, dropped
                    )
                } else {
                    format!(
                        "{phase_label} | {} 帧 | 队列丢弃 {} | 内核丢弃未知",
                        run.count, dropped
                    )
                }));
                if let Some(result) = finished {
                    // The tee records before queue admission: UI queue drops do
                    // not remove packets from the complete original stream.
                    let recording = if result.is_ok() {
                        std::fs::File::open(&run.recording.path)
                            .map(Some)
                            .map_err(|error| {
                                if lang.is_en() {
                                    format!("Unable to read original recording: {error}")
                                } else {
                                    format!("无法读取原始录制：{error}")
                                }
                            })
                    } else {
                        Ok(None)
                    };
                    let reason = match result {
                        _ if self.pktap_start_cancelled => StopReason::Failed(
                            crate::i18n::t(
                                lang,
                                "Authorization or capture startup was cancelled",
                                "已取消授权或采集启动",
                            )
                            .into(),
                        ),
                        Ok(()) if run.stopping => StopReason::UserStopped,
                        Ok(()) => StopReason::Completed,
                        Err(e) => StopReason::Failed(e),
                    };
                    events.push(CaptureEvent::FinishedRecording {
                        reason,
                        kernel_dropped: run
                            .kernel_dropped()
                            .map_or(Knowledge::Unknown, Knowledge::Known),
                        queue_dropped: dropped,
                        recording,
                    });
                    self.pktap = None;
                }
                return events;
            }
            let Some(live) = &mut self.live else {
                return Vec::new();
            };
            let mut events = Vec::new();
            let mut batch = live.capture.drain(4096);
            let state = live.capture.state();
            if matches!(state, State::Finished(_)) {
                batch.extend(live.capture.drain(usize::MAX));
            }
            live.count = live.count.saturating_add(batch.len());
            if !batch.is_empty() {
                events.push(CaptureEvent::Batch {
                    source: live.capture.source(),
                    observations: batch,
                });
            }
            let stats = live.capture.stats();
            let label = match phase {
                CapturePhase::Starting if live.authorized => {
                    crate::i18n::t(lang, "Waiting for system authorization", "等待系统授权")
                }
                CapturePhase::Starting => crate::i18n::t(lang, "Starting", "正在启动"),
                CapturePhase::Capturing => crate::i18n::t(lang, "Capturing", "采集中"),
                CapturePhase::Stopping => crate::i18n::t(lang, "Stopping", "正在停止"),
                CapturePhase::Idle => unreachable!(),
            };
            let kernel_dropped_text = stats.kernel_dropped.map_or_else(
                || crate::i18n::t(lang, "unknown", "未知").to_owned(),
                |n| n.to_string(),
            );
            let mut detail = if lang.is_en() {
                format!(
                    "{label} | {} frames | queue dropped {} | kernel dropped {kernel_dropped_text}",
                    live.count, stats.queue_dropped
                )
            } else {
                format!(
                    "{label} | {} 帧 | 队列丢弃 {} | 内核丢弃 {kernel_dropped_text}",
                    live.count, stats.queue_dropped
                )
            };
            if let State::Finished(outcome) = state {
                let denied = matches!(&outcome, Outcome::Failed(e) if e.kind == ErrorKind::PermissionDenied)
                    || (live.authorized && live.count == 0);
                let reason = match outcome {
                    Outcome::UserStopped => StopReason::UserStopped,
                    Outcome::Completed => StopReason::Completed,
                    Outcome::Failed(e) => {
                        detail = if lang.is_en() {
                            format!(
                                "Capture failed: {e} | {detail}; you can open a PCAP file, administrator privileges are not requested automatically."
                            )
                        } else {
                            format!(
                                "采集失败：{e} | {detail}；可打开 PCAP，程序不会自动申请管理员权限。"
                            )
                        };
                        StopReason::Failed(e.to_string())
                    }
                };
                self.permission_denied = denied;
                events.push(CaptureEvent::Finished {
                    reason,
                    kernel_dropped: stats
                        .kernel_dropped
                        .map_or(Knowledge::Unknown, Knowledge::Known),
                    queue_dropped: stats.queue_dropped,
                });
                self.live = None;
            }
            if self.live.is_some() {
                events.push(CaptureEvent::Status(detail));
            }
            events
        }
        #[cfg(target_os = "linux")]
        {
            use protocol_analyzer_core::linux::{ErrorKind, Outcome, State};
            use protocol_analyzer_core::{Knowledge, StopReason};
            let lang = crate::theme::thread_language();
            let phase = self.phase();
            let Some(live) = &mut self.live else {
                return Vec::new();
            };
            let mut events = Vec::new();
            let mut batch = live.capture.drain_observed(4096);
            let state = live.capture.state();
            if matches!(state, State::Finished(_)) {
                batch.extend(live.capture.drain_observed(usize::MAX));
            }
            live.count = live.count.saturating_add(batch.len());
            if !batch.is_empty() {
                events.push(CaptureEvent::BatchWithEvidence {
                    source: live.capture.source(),
                    frames: batch,
                });
            }
            let stats = live.capture.stats();
            let label = match phase {
                CapturePhase::Starting => crate::i18n::t(lang, "Starting", "正在启动"),
                CapturePhase::Capturing => crate::i18n::t(lang, "Capturing", "采集中"),
                CapturePhase::Stopping => crate::i18n::t(lang, "Stopping", "正在停止"),
                CapturePhase::Idle => unreachable!(),
            };
            let kernel_dropped_text = stats.kernel_dropped.map_or_else(
                || crate::i18n::t(lang, "unknown", "未知").to_owned(),
                |n| n.to_string(),
            );
            let detail = if lang.is_en() {
                format!(
                    "{label} | {} frames | queue dropped {} | kernel dropped {kernel_dropped_text}",
                    live.count, stats.queue_dropped
                )
            } else {
                format!(
                    "{label} | {} 帧 | 队列丢弃 {} | 内核丢弃 {kernel_dropped_text}",
                    live.count, stats.queue_dropped
                )
            };
            if let State::Finished(outcome) = state {
                let denied =
                    matches!(&outcome, Outcome::Failed(e) if e.kind == ErrorKind::PermissionDenied);
                let reason = match outcome {
                    Outcome::UserStopped => StopReason::UserStopped,
                    Outcome::Completed => StopReason::Completed,
                    Outcome::Failed(e) => StopReason::Failed(e.to_string()),
                };
                self.permission_denied = denied;
                events.push(CaptureEvent::Finished {
                    reason,
                    kernel_dropped: stats
                        .kernel_dropped
                        .map_or(Knowledge::Unknown, Knowledge::Known),
                    queue_dropped: stats.queue_dropped,
                });
                self.live = None;
            }
            if self.live.is_some() {
                events.push(CaptureEvent::Status(detail));
            }
            events
        }
        #[cfg(target_os = "windows")]
        {
            use protocol_analyzer_core::windows::{ErrorKind, Outcome, State};
            use protocol_analyzer_core::{Knowledge, StopReason};
            let lang = crate::theme::thread_language();
            let phase = self.phase();
            let Some(run) = &mut self.windows_run else {
                return Vec::new();
            };
            let capture = &run.capture;
            let mut events = Vec::new();
            let mut batch = capture.drain_observed(4096);
            let state = capture.state();
            if matches!(state, State::Finished(_)) {
                batch.extend(capture.drain_observed(usize::MAX));
            }
            run.count = run.count.saturating_add(batch.len());
            if !batch.is_empty() {
                events.push(CaptureEvent::BatchWithEvidence {
                    source: capture.source(),
                    frames: batch,
                });
            }
            let stats = capture.stats();
            let note = windows_observation_note(stats);
            if let State::Finished(outcome) = state {
                self.permission_denied =
                    matches!(&outcome, Outcome::Failed(e) if e.kind == ErrorKind::PermissionDenied);
                let reason = match (outcome, note) {
                    (Outcome::Failed(e), _) => StopReason::Failed(e.to_string()),
                    (_, Some(note)) => StopReason::Failed(note),
                    (Outcome::UserStopped, None) => StopReason::UserStopped,
                    (Outcome::Completed, None) => StopReason::Completed,
                };
                events.push(CaptureEvent::Finished {
                    reason,
                    kernel_dropped: Knowledge::Unknown,
                    queue_dropped: stats.queue_dropped,
                });
                self.windows_run = None;
            } else {
                let label = match phase {
                    CapturePhase::Starting => {
                        crate::i18n::t(lang, "Opening adapter", "正在打开网卡")
                    }
                    CapturePhase::Capturing if run.ethernet => {
                        crate::i18n::t(lang, "Ethernet", "以太网")
                    }
                    CapturePhase::Capturing => "IPv4",
                    CapturePhase::Stopping => crate::i18n::t(lang, "Stopping", "正在停止"),
                    CapturePhase::Idle => unreachable!(),
                };
                let mut msg = if lang.is_en() {
                    format!("{label} · {} frames", run.count)
                } else {
                    format!("{label} · {} 帧", run.count)
                };
                if stats.queue_dropped > 0 {
                    if lang.is_en() {
                        msg.push_str(&format!(" · queue dropped {}", stats.queue_dropped));
                    } else {
                        msg.push_str(&format!(" · 队列丢弃 {}", stats.queue_dropped));
                    }
                }
                if let Some(note) = note {
                    msg.push_str(" · ");
                    msg.push_str(&note);
                }
                events.push(CaptureEvent::Status(msg));
            }
            events
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Vec::new()
        }
    }
}

/// Serialize child creation with macOS descriptor handoff to avoid FD inheritance.
pub(super) fn spawn_child(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    #[cfg(target_os = "macos")]
    {
        protocol_analyzer_core::macos::with_descriptor_spawn_guard(|| command.spawn())
    }
    #[cfg(not(target_os = "macos"))]
    {
        command.spawn()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_observation_status_distinguishes_stream_misses_from_queue_drops() {
        use protocol_analyzer_core::windows::Stats;
        let mut stats=Stats{queue_dropped:9,..Stats::default()};
        assert_eq!(windows_observation_note(stats),None);
        stats.rejected=2;
        stats.stream_missed=7;
        let message=windows_observation_note(stats).unwrap();
        assert!(message.contains("遗漏 7 帧") && message.contains("2 条"));
    }

    #[test]
    fn process_capture_is_enabled_by_default_across_platforms() {
        let controller = CaptureController::default();
        assert!(controller.process_capture);
    }

    #[test]
    fn font_fallback_validates_sfnt_and_collection_face_index() {
        let font = include_bytes!("../assets/source-serif-4/SourceSerif4-Regular.ttf");
        assert!(sfnt_face_valid(font, 0).is_some());
        assert!(sfnt_face_valid(font, 1).is_none());
        assert!(sfnt_face_valid(&font[..32], 0).is_none());

        // A single-face TTC has absolute table offsets from the collection start.
        let mut collection = b"ttcf\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x10".to_vec();
        collection.extend_from_slice(font);
        let tables = usize::from(u16::from_be_bytes(font[4..6].try_into().unwrap()));
        for i in 0..tables {
            let at = 16 + 12 + i * 16 + 8;
            let offset = u32::from_be_bytes(collection[at..at + 4].try_into().unwrap());
            collection[at..at + 4].copy_from_slice(&(offset + 16).to_be_bytes());
        }
        assert!(sfnt_face_valid(&collection, 0).is_some());
        assert!(sfnt_face_valid(&collection, 1).is_none());
        collection[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(sfnt_face_valid(&collection, 0).is_none());
    }

    #[test]
    fn windows_fonts_dir_respects_windir_and_falls_back() {
        assert_eq!(
            windows_fonts_dir(Some(std::ffi::OsString::from(r"D:\Windows"))),
            std::path::PathBuf::from(r"D:\Windows").join("Fonts")
        );
        assert_eq!(
            windows_fonts_dir(Some(std::ffi::OsString::new())),
            std::path::PathBuf::from(r"C:\Windows").join("Fonts")
        );
        assert_eq!(
            windows_fonts_dir(None),
            std::path::PathBuf::from(r"C:\Windows").join("Fonts")
        );
    }

    #[test]
    fn merge_discovered_interfaces_deduplicates_and_selects_default() {
        let mut interfaces = vec!["raw:192.168.1.10 (Wi-Fi)".to_owned()];
        let mut selected = "raw:192.168.1.10 (Wi-Fi)".to_owned();
        merge_discovered_interfaces(
            &mut interfaces,
            &mut selected,
            vec![
                "raw:192.168.1.10 (Wi-Fi)".to_owned(),
                "pktmon:2 (Wi-Fi [全链路以太网])".to_owned(),
            ],
        );
        assert_eq!(
            interfaces,
            vec![
                "raw:192.168.1.10 (Wi-Fi)".to_owned(),
                "pktmon:2 (Wi-Fi [全链路以太网])".to_owned(),
            ]
        );
        assert_eq!(selected, "raw:192.168.1.10 (Wi-Fi)");

        let mut empty = Vec::new();
        let mut empty_selected = String::new();
        merge_discovered_interfaces(
            &mut empty,
            &mut empty_selected,
            vec!["pktmon:1 (Ethernet [全链路以太网])".to_owned()],
        );
        assert_eq!(empty_selected, "pktmon:1 (Ethernet [全链路以太网])");
    }

    #[test]
    fn windows_refresh_preserves_selected_pktmon_until_discovery_completes() {
        let raw_only = vec!["raw:192.168.1.10 (Wi-Fi)".to_owned()];
        let pktmon_entry = "pktmon:2 (Wi-Fi [以太网实时])".to_owned();

        // While async pktmon enumeration is in flight, keep the selected pktmon:* adapter.
        let mut selected = pktmon_entry.clone();
        reconcile_windows_selection_before_pktmon(&raw_only, &mut selected, true);
        assert_eq!(selected, pktmon_entry);

        // Once async pktmon enumeration completes with the adapter present, keep it selected.
        let mut interfaces = raw_only.clone();
        merge_discovered_interfaces(&mut interfaces, &mut selected, vec![pktmon_entry.clone()]);
        assert_eq!(selected, pktmon_entry);

        // If async pktmon enumeration completes without the adapter, fall back cleanly.
        let mut missing_interfaces = raw_only.clone();
        let mut stale_selected = "pktmon:99 (Removed [以太网实时])".to_owned();
        reconcile_windows_selection_before_pktmon(&missing_interfaces, &mut stale_selected, true);
        assert_eq!(stale_selected, "pktmon:99 (Removed [以太网实时])");
        merge_discovered_interfaces(
            &mut missing_interfaces,
            &mut stale_selected,
            vec![pktmon_entry.clone()],
        );
        assert_eq!(stale_selected, "raw:192.168.1.10 (Wi-Fi)");

        // If no pktmon discovery is in flight (e.g. spawn failed or channel disconnected),
        // fall back immediately instead of leaving a missing pktmon:* adapter selected.
        let mut no_discovery_selected = pktmon_entry;
        reconcile_windows_selection_before_pktmon(&raw_only, &mut no_discovery_selected, false);
        assert_eq!(no_discovery_selected, "raw:192.168.1.10 (Wi-Fi)");

        // Non-pktmon missing selections still fall back immediately on refresh.
        let mut missing_raw = "raw:10.0.0.9 (Offline)".to_owned();
        reconcile_windows_selection_before_pktmon(&raw_only, &mut missing_raw, true);
        assert_eq!(missing_raw, "raw:192.168.1.10 (Wi-Fi)");
    }

    #[test]
    fn configure_fonts_populates_numeric_fallbacks_without_tofu() {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut style = (*ctx.style()).clone();
        configure_fonts(&cc, &mut style);
        crate::theme::install_numeric_font(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            ctx.fonts(|fonts| {
                let locked = fonts.lock();
                let chain = locked
                    .fonts
                    .definitions()
                    .families
                    .get(&crate::theme::numeric_family())
                    .expect("numeric family configured");
                assert_eq!(
                    chain.first().map(String::as_str),
                    Some(crate::theme::NUMERALS)
                );
                assert!(
                    chain.len() > 1,
                    "numeric family must include fallback fonts, got {chain:?}"
                );
                drop(locked);

                let num = crate::theme::numeric(12.0);
                assert!(fonts.has_glyphs(&num, "0123456789.,:"));
                #[cfg(target_os = "macos")]
                {
                    for ch in ['⌘', '✗', '↔', '●', '包', '秒', '共', '帧'] {
                        assert!(
                            fonts.has_glyph(&num, ch),
                            "macOS numeric() font chain missing glyph {ch:?}"
                        );
                    }
                }
            });
        });
    }

    #[test]
    fn windows_cjk_candidates_exclude_simsunb_and_prefer_yahei() {
        assert_eq!(
            WINDOWS_CJK_FONT_CANDIDATES,
            &[
                ("msyh.ttc", 0),
                ("msyh.ttf", 0),
                ("msyhl.ttc", 0),
                ("deng.ttf", 0),
                ("simsun.ttc", 0),
            ]
        );
        assert!(WINDOWS_CJK_FONT_CANDIDATES
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("simsunb.ttf")));
    }

    #[test]
    fn windows_window_icon_decodes_embedded_ico_png() {
        let icon = window_icon().expect("embedded ProtocolAnalyzer.ico should decode");
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
        assert!(extract_largest_ico_png(&[]).is_none());
        assert!(extract_largest_ico_png(&[0, 0, 2, 0, 1, 0]).is_none());
    }
}
