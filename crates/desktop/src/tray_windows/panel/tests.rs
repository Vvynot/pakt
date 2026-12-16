use super::*;
use crate::live_telemetry::{MiniAppNode, MiniLink, MiniPeerNode, WatchLiveSample};
use crate::tray_windows::Readout;
use std::sync::Arc;

fn live() -> TrayTelemetry {
    let mut data = Readout {
        seconds: 13,
        frames: 469,
        up: 13414,
        down: 56730,
        other: 0,
        peak: 11264,
        ..Readout::default()
    };
    for (i, (up, down)) in [
        (0, 0),
        (0, 0),
        (580, 810),
        (620, 1820),
        (845, 1770),
        (763, 2610),
        (890, 6450),
        (1170, 7520),
        (1580, 6370),
        (2120, 4080),
        (1660, 5120),
        (2560, 7390),
        (3072, 8192),
    ]
    .into_iter()
    .enumerate()
    {
        data.history.push_back(TimelineBin {
            up_bps: up,
            down_bps: down,
            pps: 16 + i as u64 * 5,
            warnings: u32::from(matches!(i, 3 | 5 | 7 | 8)),
            ..Default::default()
        });
    }
    let details = &mut data.details;
    details.active_flows = 52;
    details.active_apps = 6;
    details.active_peers = 75;
    details.errors.tcp_rst = 4;
    for (name, bytes) in [("Browser", 40960), ("Mail", 4096), ("Notes", 3072)] {
        details.top_apps.push(MiniAppNode {
            name: name.into(),
            bytes,
            ..Default::default()
        });
    }
    for (protocol, label) in [
        ("TCP", "192.0.2.45:443"),
        ("ICMP", "2001:db8::561:beef"),
        ("TCP", "198.51.100.7:80"),
    ] {
        details.top_peers.push(MiniPeerNode {
            protocol: protocol.into(),
            label: label.into(),
            ..Default::default()
        });
    }
    details.links = vec![
        MiniLink {
            app_idx: 0,
            peer_idx: 0,
            bytes: 40960,
            has_error: false,
        },
        MiniLink {
            app_idx: 1,
            peer_idx: 2,
            bytes: 4096,
            has_error: false,
        },
    ];
    TrayTelemetry {
        interface: "raw:192.0.2.116 (Example long adapter name)".into(),
        capturing: true,
        can_capture: true,
        can_mark: true,
        can_review: true,
        generation: 12,
        total_frames: data.frames,
        readout: Arc::new(data),
        ..Default::default()
    }
}

fn render(panel: &mut Panel, t: &TrayTelemetry, lang: Language, dpi: i32, name: &str) {
    let (w, h, _) = panel.size(t, dpi, PixelRect::from_xywh(0, 0, 2560, 1540));
    let pix = panel.render(t, lang, false, w, h).unwrap();
    assert_eq!((pix.width(), pix.height()), (w as u32, h as u32));
    for (i, (a, hit)) in panel.zones.iter().enumerate() {
        assert!(
            a.left >= 0 && a.top >= 0 && a.right <= w && a.bottom <= h,
            "{hit:?} out of bounds {a:?}"
        );
        assert_eq!(
            panel
                .hit((a.left + a.right) / 2, (a.top + a.bottom) / 2)
                .as_ref(),
            Some(hit)
        );
        for (b, other) in &panel.zones[i + 1..] {
            assert!(
                a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top,
                "{hit:?} and {other:?} overlap, {a:?} {b:?}"
            );
        }
    }
    if let Some(dir) = std::env::var_os("PAKT_QA_PANEL_DIR") {
        let file = std::path::Path::new(&dir).join(format!("{name}-{lang:?}-{dpi}.png"));
        image::save_buffer(
            file,
            pix.data(),
            pix.width(),
            pix.height(),
            image::ColorType::Rgba8,
        )
        .unwrap();
    }
}

#[test]
fn render_monitor_states_and_hit_targets_at_windows_scales() {
    let mut p = Panel::default();
    let mut t = live();
    for lang in [Language::En, Language::ZhCn] {
        for dpi in [96, 120, 144, 192] {
            render(&mut p, &t, lang, dpi, "live");
        }
    }
    p.packets = true;
    Arc::make_mut(&mut t.readout).watches = (0..6)
        .map(|i| WatchLiveSample {
            id: i.to_string(),
            name: format!("Example track {}", i + 1),
            color_idx: i,
            total_frames: 15,
            total_bytes: 8192,
            down_bps: 640,
            up_bps: 260,
            pps: 12,
            sparkline: vec![1, 4, 12, 32, 64, 100, 250, 780, 203, 900],
            ..Default::default()
        })
        .collect();
    render(&mut p, &t, Language::ZhCn, 120, "pinned");
    p.collapsed = true;
    render(&mut p, &t, Language::En, 144, "collapsed");
    let mut idle = TrayTelemetry::default();
    p = Panel::default();
    render(&mut p, &idle, Language::ZhCn, 120, "idle");
    assert!(!p
        .zones
        .iter()
        .any(|(_, h)| *h == Hit::Dispatch(TrayAction::StartCapture)));
    idle.can_capture = true;
    idle.interface = "Ethernet".into();
    idle.can_cycle = true;
    render(&mut p, &idle, Language::En, 96, "ready");
}

#[test]
fn health_stays_compact_for_warnings_and_expands_only_for_errors_or_drops() {
    use crate::live_telemetry::{AlertKind, RecentAlert};
    let mut t = live();
    let mut p = Panel::default();
    assert_eq!(Panel::health_height(&t), 30);
    Arc::make_mut(&mut t.readout).dropped = 7;
    assert_eq!(Panel::health_height(&t), 64);
    assert!(summary(&t, Language::En).contains("7 drops"));
    let details = &mut Arc::make_mut(&mut t.readout).details;
    details.errors.tls_alert = 1;
    details.severe_errors.tls_alert = 1;
    details.recent_alerts = vec![
        RecentAlert {
            kind: AlertKind::TlsAlert,
            severity: 2,
            summary: "TLS 告警".into(),
            endpoint: "192.0.2.45:443".into(),
            app: Some("Browser".into()),
            count: 1,
            time_ns: 10,
        },
        RecentAlert {
            kind: AlertKind::TcpRst,
            severity: 1,
            summary: "TCP RST".into(),
            endpoint: "[2001:db8::9]:443".into(),
            app: None,
            count: 4,
            time_ns: 8,
        },
    ];
    assert_eq!(Panel::health_height(&t), 104);
    for lang in [Language::ZhCn, Language::En] {
        render(&mut p, &t, lang, 120, "alerts");
    }
    assert!(p.zones.iter().any(|(_, h)| matches!(
        h,
        Hit::Dispatch(TrayAction::Monitor(_, Command::ClearAlerts))
    )));
}

#[test]
fn monitor_keyboard_and_pointer_use_the_displayed_identity() {
    let mut p = Panel::default();
    let mut t = live();
    render(&mut p, &t, Language::En, 96, "actions");
    p.key(9, false);
    assert_eq!(p.focus, Some(Hit::Copy));
    assert!(
        matches!(p.key(13,false),Some(TrayAction::Monitor(12,Command::Copy(s))) if s.contains("469 frames"))
    );
    p.key(9, false);
    p.key(32, false);
    assert!(p.pinned);
    assert!(p.pointer(375, 190));
    assert_eq!(p.scrub, Some(59));
    p.press(32, 60);
    assert!(p.release(337, 60).is_none());
    assert!(p.release(337, 60).is_none());
    p.press(337, 60);
    assert_eq!(p.release(337, 60), Some(TrayAction::StopCapture));
    p.press(120, 360);
    Arc::make_mut(&mut t.readout).details.top_apps.swap(0, 1);
    render(&mut p, &t, Language::En, 96, "changed");
    assert!(
        p.release(120, 360).is_none(),
        "never pin the wrong row after a refresh"
    );
    p.press(120, 360);
    assert_eq!(
        p.release(120, 360),
        Some(TrayAction::Monitor(12, Command::PinApp("Mail".into())))
    );
    p.press(337, 60);
    p.cancel_press();
    assert!(p.release(337, 60).is_none());
    p.press(337, 60);
    t.generation += 2;
    render(&mut p, &t, Language::En, 96, "replaced");
    assert!(
        p.release(337, 60).is_none(),
        "stale Stop after session replacement"
    );
    assert!(p.pinned);
    assert!(p.copied_at.is_none());
}

#[test]
fn monitor_fits_short_and_negative_work_areas() {
    let mut t = live();
    Arc::make_mut(&mut t.readout).watches = vec![WatchLiveSample::default(); 6];
    for dpi in [96, 120, 144, 168, 192, 288, 384] {
        for work in [
            PixelRect::from_xywh(-1280, 0, 1280, 680),
            PixelRect::from_xywh(0, -640, 800, 580),
        ] {
            let (w, h, gap) = Panel::default().size(&t, dpi, work);
            assert!(w + gap * 2 <= work.width() && h + gap * 2 <= work.height());
        }
    }
}
