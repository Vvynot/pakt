//! Display and menu options are portable; session-specific rules stay in
//! workbench-v3. Old application builds can still open the same workbench.
use super::{timeline_ui, workbench_preferences as storage, Analyzer, ChartStyle};
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Closing {
    Ask,
    #[default]
    Background,
    Save,
    Discard,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum IdleClose {
    #[default]
    HideToTray,
    QuitApp,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum MenuBarStyle {
    IconOnly,
    #[default]
    TotalRate,
    DualRate,
}

#[cfg(target_os = "macos")]
impl From<MenuBarStyle> for crate::resident::MenuBarStyle {
    fn from(style: MenuBarStyle) -> Self {
        match style {
            MenuBarStyle::IconOnly => Self::IconOnly,
            MenuBarStyle::TotalRate => Self::TotalRate,
            MenuBarStyle::DualRate => Self::DualRate,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Chart {
    Bars,
    Line,
    #[default]
    Smooth,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DiskReserve {
    #[default]
    One,
    Two,
    Five,
    Ten,
}
impl DiskReserve {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) fn gib(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Five => 5,
            Self::Ten => 10,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Settings {
    #[serde(default)]
    pub language: crate::i18n::Language,
    pub bytes: bool,
    chart: Chart,
    pub close: Closing,
    pub idle_close: IdleClose,
    #[serde(default = "default_true")]
    pub show_menu_bar: bool,
    pub show_speed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    menu_bar_style: Option<MenuBarStyle>,
    pub motion_off: bool,
    pub disk_reserve: DiskReserve,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: crate::i18n::Language::default(),
            bytes: false,
            chart: Chart::default(),
            close: Closing::default(),
            idle_close: IdleClose::default(),
            show_menu_bar: true,
            show_speed: true,
            menu_bar_style: None,
            motion_off: false,
            disk_reserve: DiskReserve::default(),
        }
    }
}

#[derive(Clone)]
struct State {
    options: Settings,
    writable: bool,
    error: Option<String>,
}

impl Settings {
    pub fn apply(self, app: &mut Analyzer, ctx: &egui::Context) {
        use timeline_ui::TimelineMetric::*;
        crate::i18n::set(ctx, self.language);
        timeline_ui::set_timeline_metric(
            ctx,
            if self.bytes {
                BytesPerSecond
            } else {
                PacketsPerSecond
            },
        );
        app.chart_style = match self.chart {
            Chart::Bars => ChartStyle::Bars,
            Chart::Line => ChartStyle::Line,
            Chart::Smooth => ChartStyle::Smooth,
        };
    }
    pub fn set_chart(&mut self, style: ChartStyle) {
        self.chart = match style {
            ChartStyle::Bars => Chart::Bars,
            ChartStyle::Line => Chart::Line,
            ChartStyle::Smooth => Chart::Smooth,
        };
    }
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn effective_menu_bar_style(&self) -> MenuBarStyle {
        self.menu_bar_style.unwrap_or(if self.show_speed {
            MenuBarStyle::TotalRate
        } else {
            MenuBarStyle::IconOnly
        })
    }
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn set_menu_bar_style(&mut self, style: MenuBarStyle) {
        self.menu_bar_style = Some(style);
        self.show_speed = style != MenuBarStyle::IconOnly;
    }
}

fn key() -> egui::Id {
    egui::Id::new("display-preferences")
}
fn path() -> io::Result<PathBuf> {
    let path = storage::application_path()?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("设置路径无效"))?
        .to_string_lossy();
    Ok(path.with_file_name(format!("{name}.display-v1.json")))
}
fn parse(data: &[u8]) -> io::Result<Settings> {
    serde_json::from_slice(data).map_err(io::Error::other)
}
pub(super) fn load(ctx: &egui::Context, readonly: bool) -> Settings {
    let mut state = State {
        options: Settings::default(),
        writable: !readonly,
        error: None,
    };
    if !readonly {
        match path()
            .and_then(|p| storage::read_private(&p))
            .and_then(|v| v.as_deref().map(parse).transpose())
        {
            Ok(Some(value)) => state.options = value,
            Ok(None) => {}
            Err(e) => {
                state.writable = false;
                state.error = Some(e.to_string());
            }
        }
    }
    let value = state.options;
    crate::i18n::set(ctx, value.language);
    ctx.data_mut(|d| d.insert_temp(key(), state));
    value
}
pub(super) fn current(ctx: &egui::Context) -> Settings {
    ctx.data(|d| d.get_temp::<State>(key()))
        .map(|s| s.options)
        .unwrap_or_default()
}
pub(super) fn issue(ctx: &egui::Context) -> Option<String> {
    ctx.data(|d| d.get_temp::<State>(key()))
        .and_then(|s| s.error)
}
pub(super) fn change(ctx: &egui::Context, update: impl FnOnce(&mut Settings)) {
    let mut state = ctx.data(|d| d.get_temp::<State>(key())).unwrap_or(State {
        options: Default::default(),
        writable: false,
        error: None,
    });
    let previous = state.options;
    update(&mut state.options);
    if previous == state.options {
        return;
    }
    let language_changed = previous.language != state.options.language;
    crate::i18n::set(ctx, state.options.language);
    if state.writable {
        let result = path().and_then(|p| {
            storage::store_private(&p, &serde_json::to_vec(&state.options)?, &mut false, |d| {
                parse(d).map(|_| ())
            })
        });
        if let Err(e) = result {
            state.writable = false;
            state.error = Some(e.to_string());
        }
    }
    ctx.data_mut(|d| d.insert_temp(key(), state));
    if language_changed {
        ctx.request_repaint();
    }
}

#[test]
fn settings_preserve_previous_workbench_and_unknown_values() {
    let ctx = egui::Context::default();
    load(&ctx, true);
    change(&ctx, |s| {
        s.bytes = true;
        s.set_chart(ChartStyle::Line);
        s.close = Closing::Background;
    });
    let saved = current(&ctx);
    let decoded = parse(&serde_json::to_vec(&saved).unwrap()).unwrap();
    assert!(decoded == saved && decoded.bytes && decoded.chart == Chart::Line);
    assert!(parse(br#"{"future":true}"#).is_err());
    assert!(parse(br#"{"close":"erase"}"#).is_err());
    assert_eq!(parse(br#"{"close":"discard"}"#).unwrap().close, Closing::Discard);
    assert_eq!(parse(br#"{"close":"ask"}"#).unwrap().disk_reserve.gib(), 1);
    assert_eq!(
        parse(br#"{"disk_reserve":"five"}"#)
            .unwrap()
            .disk_reserve
            .gib(),
        5
    );
    assert!(parse(br#"{"disk_reserve":0}"#).is_err());
}

#[test]
fn menu_bar_style_idle_close_and_legacy_show_speed_compat() {
    let defaults = Settings::default();
    assert_eq!(defaults.idle_close, IdleClose::HideToTray);
    assert_eq!(defaults.effective_menu_bar_style(), MenuBarStyle::TotalRate);
    assert!(defaults.show_menu_bar);
    assert!(defaults.show_speed);
    assert!(!defaults.motion_off);

    // Legacy display-v1.json files without menu_bar_style map show_speed seamlessly.
    let legacy_on = parse(br#"{"show_speed":true}"#).unwrap();
    assert_eq!(legacy_on.effective_menu_bar_style(), MenuBarStyle::TotalRate);
    let legacy_off = parse(br#"{"show_speed":false}"#).unwrap();
    assert_eq!(legacy_off.effective_menu_bar_style(), MenuBarStyle::IconOnly);

    // Explicit menu_bar_style persists alongside backwards-compatible show_speed.
    let mut dual = Settings::default();
    dual.set_menu_bar_style(MenuBarStyle::DualRate);
    dual.idle_close = IdleClose::QuitApp;
    dual.motion_off = true;
    assert!(dual.show_speed);
    let json = serde_json::to_string(&dual).unwrap();
    assert!(json.contains(r#""menu_bar_style":"dual_rate""#));
    assert!(json.contains(r#""show_speed":true"#));
    assert!(json.contains(r#""idle_close":"quit_app""#));
    let decoded = parse(json.as_bytes()).unwrap();
    assert_eq!(decoded, dual);
    assert_eq!(decoded.effective_menu_bar_style(), MenuBarStyle::DualRate);
    assert_eq!(decoded.idle_close, IdleClose::QuitApp);
    assert!(decoded.motion_off);

    let mut icon_only = Settings::default();
    icon_only.set_menu_bar_style(MenuBarStyle::IconOnly);
    assert!(!icon_only.show_speed);
    let decoded_icon = parse(&serde_json::to_vec(&icon_only).unwrap()).unwrap();
    assert_eq!(decoded_icon.effective_menu_bar_style(), MenuBarStyle::IconOnly);
    assert!(!decoded_icon.show_speed);

    assert_eq!(
        parse(br#"{"menu_bar_style":"icon_only","show_speed":true}"#)
            .unwrap()
            .effective_menu_bar_style(),
        MenuBarStyle::IconOnly
    );
    assert!(parse(br#"{"idle_close":"minimize"}"#).is_err());
    assert!(parse(br#"{"menu_bar_style":"sparkline"}"#).is_err());
}

#[test]
fn show_menu_bar_defaults_true_round_trips_and_rejects_unknown_fields() {
    assert!(Settings::default().show_menu_bar);

    // Legacy JSON without "show_menu_bar" deserializes with show_menu_bar == true.
    assert!(parse(br#"{}"#).unwrap().show_menu_bar);
    assert!(
        parse(br#"{"show_speed":true,"idle_close":"hide_to_tray"}"#)
            .unwrap()
            .show_menu_bar
    );

    // Explicit false round-trips cleanly.
    let mut hidden = Settings::default();
    hidden.show_menu_bar = false;
    let json = serde_json::to_string(&hidden).unwrap();
    assert!(json.contains(r#""show_menu_bar":false"#));
    let decoded = parse(json.as_bytes()).unwrap();
    assert_eq!(decoded, hidden);
    assert!(!decoded.show_menu_bar);
    assert!(!parse(br#"{"show_menu_bar":false}"#).unwrap().show_menu_bar);

    // Unknown fields remain rejected.
    assert!(parse(br#"{"future":true}"#).is_err());
    assert!(parse(br#"{"show_menu_bar":false,"future":true}"#).is_err());
}

#[test]
fn default_language_in_presentation_settings_is_english() {
    assert_eq!(Settings::default().language, crate::i18n::Language::En);

    let ctx = egui::Context::default();
    let loaded = load(&ctx, true);
    assert_eq!(loaded.language, crate::i18n::Language::En);
    assert_eq!(crate::i18n::current(&ctx), crate::i18n::Language::En);
    assert!(crate::i18n::is_en(&ctx));
}

#[test]
fn display_json_without_language_defaults_to_english_and_roundtrips_zh_cn() {
    // Legacy display-v1.json without `"language"` must deserialize to English.
    let legacy = parse(br#"{"bytes":true,"show_menu_bar":true,"idle_close":"hide_to_tray"}"#).unwrap();
    assert_eq!(legacy.language, crate::i18n::Language::En);

    // Explicit `"en"` and `"zh-cn"` round-trip cleanly.
    let mut zh = Settings::default();
    zh.language = crate::i18n::Language::ZhCn;
    let json = serde_json::to_string(&zh).unwrap();
    assert!(json.contains(r#""language":"zh-cn""#), "serialized: {json}");
    let decoded = parse(json.as_bytes()).unwrap();
    assert_eq!(decoded, zh);
    assert_eq!(decoded.language, crate::i18n::Language::ZhCn);

    let decoded_en = parse(br#"{"language":"en"}"#).unwrap();
    assert_eq!(decoded_en.language, crate::i18n::Language::En);
    assert!(parse(br#"{"language":"unknown"}"#).is_err());
}
