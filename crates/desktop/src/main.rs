#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod analyzer;
mod capture_clock;
mod drawer_presentation;
mod i18n;
mod journey;
mod live_tail;
mod live_telemetry;
mod local_viewport;
mod navigation;
mod packet_filter_ui;
mod packet_list;
mod platform;
mod platform_window;
mod recording_library;
mod recording_marks;
#[cfg(unix)]
mod recording_staging;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod recording_storage_preferences;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod recording_storage_view;
mod remote;
#[cfg(target_os="macos")]
mod resident;
mod source;
mod swr;
mod theme;
mod tray_windows;

fn main() -> eframe::Result {
    #[cfg(target_os="macos")]
    if resident::entry(){return Ok(())}
    analyzer::run()
}
