use super::*;
use crate::live_telemetry::display::{
    compact_bytes_short as compact, log_bps_ceiling, log_y_norm, LOG_BPS_FLOOR,
};
use crate::live_telemetry::{TelemetrySnapshot, WatchLiveSample};

const TRACK_COLORS: [Ink; 6] = [BLUE, GREEN, 0x8860cc, AMBER, 0xec558d, 0x258d9d];

impl Dashboard<'_> {
    pub(super) fn watches(&mut self, y: f32, h: f32) {
        self.card(y, h);
        self.draw_pin(27., y + 12., BLUE);
        self.canvas.text(
            [36., y + 1., 200., 22.],
            self.tr("Pinned monitors", "钉选盯盘"),
            11.,
            true,
            TEXT,
            Left,
        );
        let watches = &self.t.readout.watches;
        let label = if watches.is_empty() {
            self.tr("None pinned", "未钉选").to_string()
        } else {
            format!("{} / {MAX_STATUS_WATCHES}", watches.len())
        };
        self.canvas.text(
            [245., y + 1., 131., 22.],
            &label,
            9.,
            false,
            SECONDARY,
            Right,
        );
        self.canvas
            .line(&[(22., y + 24.), (378., y + 24.)], DIVIDER, 0.8);
        if watches.is_empty() {
            self.canvas.text(
                [20., y + 25., 360., 31.],
                self.tr(
                    "Pin an app, host or rule in Workbench to monitor it here.",
                    "在工作台点「钉选监控」可将关注应用、域名或规则固定到此独立盯盘",
                ),
                9.6,
                false,
                SECONDARY,
                Center,
            );
        }
        for (i, watch) in watches.iter().take(MAX_STATUS_WATCHES).enumerate() {
            self.watch_row(y + 24. + i as f32 * 30., watch);
        }
    }

    fn watch_row(&mut self, y: f32, w: &WatchLiveSample) {
        let ink = TRACK_COLORS[w.color_idx as usize % TRACK_COLORS.len()];
        let row = [20., y + 1., 330., 28.];
        let hot = self.zone(row, self.action(Command::FocusWatch(w.id.clone())));
        if hot {
            self.canvas.rect(row, 5., 0xe4eefa, 0xe4eefa);
        }
        self.canvas.dot(27., y + 15., 3., ink);
        self.canvas
            .text([36., y + 1., 112., 15.], &w.name, 10., true, TEXT, Left);
        let detail = if hot && self.t.capturing {
            format!(
                "↑ {}  ↓ {}  {} pps",
                speed(w.up_bps),
                speed(w.down_bps),
                w.pps
            )
        } else if w.errors > 0 {
            format!(
                "{} · {} {}",
                bytes(w.total_bytes),
                w.errors,
                self.tr("alerts", "异常")
            )
        } else {
            format!(
                "{} · {}",
                bytes(w.total_bytes),
                format_frames_total(w.total_frames, self.lang)
            )
        };
        self.canvas.text(
            [36., y + 15., 139., 12.],
            &detail,
            8.2,
            false,
            if w.errors > 0 { AMBER } else { MUTED },
            Left,
        );
        let ceiling = log_bps_ceiling(w.sparkline.iter().max().copied().unwrap_or(0));
        let points = w
            .sparkline
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let pos = 30 - w.sparkline.len().min(30) + i;
                (
                    177. + pos as f32 * 2.9,
                    y + 23. - log_y_norm(*b, ceiling, LOG_BPS_FLOOR) as f32 * 16.,
                )
            })
            .collect::<Vec<_>>();
        self.canvas.line(&points, ink, 1.2);
        let rate = if !self.t.capturing {
            format_frames_total(w.total_frames, self.lang)
        } else if w.up_bps > 0 && w.down_bps > 0 {
            format!("↑{} ↓{}", compact(w.up_bps), compact(w.down_bps))
        } else {
            speed(
                w.up_bps
                    .saturating_add(w.down_bps)
                    .saturating_add(w.other_bps),
            )
        };
        self.canvas
            .text([262., y + 1., 85., 28.], &rate, 10., true, ink, Right);
        let remove = [353., y + 4., 22., 22.];
        let hot = self.zone(remove, self.action(Command::Unpin(w.id.clone())));
        if hot {
            self.canvas.rect(remove, 10., 0xf9dfdf, 0xf9dfdf);
        }
        self.canvas.text(
            remove,
            "×",
            15.,
            false,
            if hot { RED } else { MUTED },
            Center,
        );
    }

    pub(super) fn topology(&mut self, y: f32, h: f32) {
        let details = &self.t.readout.details;
        self.card(y, h);
        self.canvas.text(
            [24., y + 2., 67., 24.],
            self.tr("Topology", "实时拓扑"),
            11.,
            true,
            TEXT,
            Left,
        );
        let count = if self.lang.is_en() {
            format!(
                "{} apps · {} peers",
                details.active_apps, details.active_peers
            )
        } else {
            format!(
                "{} 应用 · {} 远端",
                details.active_apps, details.active_peers
            )
        };
        self.canvas.text(
            [80., y + 2., 180., 24.],
            &count,
            9.5,
            false,
            SECONDARY,
            Left,
        );
        let toggle = [265., y + 5., 53., 18.];
        let hot = self.zone(toggle, Hit::Collapse);
        let label = if self.panel.collapsed {
            self.tr("Expand", "展开")
        } else {
            self.tr("Collapse", "收起")
        };
        self.canvas.rect(toggle, 5., DIVIDER, DIVIDER);
        let ink = if hot { BLUE } else { MUTED };
        self.canvas
            .text([266., y + 5., 43., 18.], label, 8.7, true, ink, Center);
        self.chevron(311., y + 14., self.panel.collapsed, ink);
        let open = [320., y + 2., 60., 24.];
        let hot = self.zone(open, self.action(Command::Topology));
        self.canvas.text(
            open,
            self.tr("Workbench ›", "工作台 ›"),
            9.,
            true,
            if hot { BLUE } else { MUTED },
            Right,
        );
        if self.panel.collapsed {
            return;
        }
        if details.top_apps.is_empty() && details.top_peers.is_empty() {
            self.canvas.text(
                [24., y + 35., 352., 45.],
                self.tr("No active connections", "暂无活动连接"),
                10.,
                false,
                SECONDARY,
                Center,
            );
            return;
        }
        let row_top = |idx: usize| y + 28. + idx as f32 * 26.;
        let can_pin = self.t.readout.watches.len() < MAX_STATUS_WATCHES;
        let focused = self.panel.hover.as_ref().or(self.panel.focus.as_ref());
        let max = details
            .links
            .iter()
            .map(|l| l.bytes)
            .max()
            .unwrap_or(0)
            .max(1) as f32;
        for link in &details.links {
            if link.app_idx >= 3 || link.peer_idx >= 3 {
                continue;
            }
            let (Some(app), Some(peer)) = (
                details.top_apps.get(link.app_idx),
                details.top_peers.get(link.peer_idx),
            ) else {
                continue;
            };
            let active = match focused {
                Some(Hit::Dispatch(TrayAction::Monitor(_, Command::PinApp(name)))) => {
                    name == &app.name
                }
                Some(Hit::Dispatch(TrayAction::Monitor(_, Command::PinPeer { label, .. }))) => {
                    label == &peer.label
                }
                _ => true,
            };
            let y0 = row_top(link.app_idx) + 11.;
            let y1 = row_top(link.peer_idx) + 11.;
            let mut path = PathBuilder::new();
            path.move_to(150., y0);
            path.cubic_to(179., y0, 183., y1, 212., y1);
            let ink = if !active {
                DIVIDER
            } else if link.has_error {
                0xe79169
            } else {
                0x81b4fa
            };
            if let Some(path) = path.finish() {
                self.canvas
                    .stroke(&path, ink, 1.15 + 1.4 * (link.bytes as f32 / max).sqrt());
            }
        }
        for (i, app) in details.top_apps.iter().take(3).enumerate() {
            let top = row_top(i);
            let r = [24., top, 126., 22.];
            let unknown = app.name == "其他进程" || app.name.is_empty();
            let hot =
                !unknown && can_pin && self.zone(r, self.action(Command::PinApp(app.name.clone())));
            let label = if unknown {
                self.tr("Unattributed", "未归属").to_string()
            } else {
                friendly_process_name(&app.name)
            };
            let volume = if hot {
                self.tr("Pin", "钉选").to_string()
            } else {
                compact(app.bytes)
            };
            self.node(r, hot, app.errors > 0);
            self.canvas
                .text([30., top, 84., 22.], &label, 10., true, TEXT, Left);
            self.canvas.text(
                [114., top, 30., 22.],
                &volume,
                8.,
                false,
                if hot { BLUE } else { SECONDARY },
                Right,
            );
        }
        for (i, peer) in details.top_peers.iter().take(3).enumerate() {
            let top = row_top(i);
            let r = [212., top, 164., 22.];
            let hot = can_pin
                && self.zone(
                    r,
                    self.action(Command::PinPeer {
                        label: peer.label.clone(),
                        display: peer.display_label.clone(),
                    }),
                );
            self.node(r, hot, peer.errors > 0);
            let label = if peer.display_label.is_empty() {
                &peer.label
            } else {
                &peer.display_label
            };
            let protocol = peer.protocol.to_ascii_uppercase();
            let ink = match protocol.as_str() {
                "ICMP" | "ICMPV6" => 0xdb521e,
                "UDP" | "QUIC" => 0x058c93,
                "DNS" => 0x117849,
                _ => 0x5b64ef,
            };
            let bg = mix(CARD, ink, 12);
            self.canvas.rect([217., top + 4.5, 27., 13.], 3., bg, bg);
            self.canvas.text(
                [217., top + 4.5, 27., 13.],
                &protocol,
                7.8,
                true,
                ink,
                Center,
            );
            self.canvas.text(
                [248., top, 123., 22.],
                label,
                9.7,
                false,
                if hot { BLUE } else { TEXT },
                Left,
            );
        }
    }

    fn node(&mut self, r: Rect, hot: bool, error: bool) {
        let border = if hot {
            BLUE
        } else if error {
            0xf0c8b3
        } else {
            0xe0e3e7
        };
        self.canvas
            .rect(r, 6., if hot { 0xe4efff } else { 0xfdfdfe }, border);
    }

    pub(super) fn health(&mut self, y: f32) {
        let d = &self.t.readout;
        let e = &d.details.errors;
        let h = Panel::health_height(self.t);
        self.card(y, h as f32);
        let severe = h > 30;
        let alert = severe || e.total() > 0 || d.details.total_warn_frames > 0;
        let color = if severe {
            RED
        } else if alert {
            AMBER
        } else if self.t.capturing {
            GREEN
        } else {
            MUTED
        };
        let title = if alert {
            alert_text(&d.details, d.dropped, severe, self.lang)
        } else if self.t.remote_connected {
            self.tr("Remote connected", "远端已连接").to_string()
        } else if self.t.capturing {
            self.tr("Healthy", "监控正常").to_string()
        } else if d.frames > 0 {
            self.tr("Last capture", "上次采集").to_string()
        } else {
            self.tr("Standby", "监控待机").to_string()
        };
        self.canvas.dot(26., y + 15., 3., color);
        let title_w = (self.canvas.measure(&title, 10.5, true) + 2.).min(130.);
        self.canvas
            .text([34., y + 2., title_w, 26.], &title, 10.5, true, color, Left);
        let frames = format_frames_total(self.t.total_frames, self.lang);
        let counts = if d.frames == 0 {
            frames
        } else {
            format!("{frames} · {}", bytes(d.bytes()))
        };
        self.canvas.text(
            [43. + title_w, y + 2., 236. - title_w, 26.],
            &counts,
            9.3,
            false,
            SECONDARY,
            Left,
        );
        let clear = [285., y + 6., 38., 18.];
        let hot = self.zone(
            clear,
            if alert {
                self.action(Command::ClearAlerts)
            } else {
                Hit::Dispatch(TrayAction::OpenSettings)
            },
        );
        self.canvas.rect(clear, 5., DIVIDER, DIVIDER);
        let label = if alert {
            self.tr("Clear", "清除")
        } else {
            self.tr("Settings", "设置")
        };
        self.canvas.text(
            clear,
            label,
            8.5,
            true,
            if hot { BLUE } else { MUTED },
            Center,
        );
        let diag = [325., y + 2., 53., 26.];
        let hot = self.zone(diag, self.action(Command::Diagnostics));
        self.canvas.text(
            diag,
            self.tr("Diagnose ›", "诊断 ›"),
            9.4,
            true,
            if hot { BLUE } else { MUTED },
            Right,
        );
        if severe {
            self.health_details(y + 30.);
        }
    }

    fn health_details(&mut self, y: f32) {
        let d = &self.t.readout;
        let e = &d.details.errors;
        let severe = &d.details.severe_errors;
        self.canvas.line(&[(22., y), (378., y)], DIVIDER, 0.8);
        let counters = [
            ("RST", e.tcp_rst, severe.tcp_rst),
            (
                self.tr("Zero wnd", "零窗口"),
                e.tcp_zero_win,
                severe.tcp_zero_win,
            ),
            ("ICMP", e.icmp_err, severe.icmp_err),
            ("DNS", e.dns_err, severe.dns_err),
            ("TLS", e.tls_alert, severe.tls_alert),
            (self.tr("Drops", "丢包"), d.dropped, d.dropped),
        ];
        for (i, (label, total, errors)) in counters.into_iter().enumerate() {
            let x = 20. + 60. * i as f32;
            let ink = if errors > 0 {
                RED
            } else if total > 0 {
                AMBER
            } else {
                MUTED
            };
            self.canvas
                .text([x, y + 2., 60., 13.], label, 8.6, false, SECONDARY, Center);
            self.canvas.text(
                [x, y + 14., 60., 14.],
                &crate::theme::grouped_u64(total),
                10.,
                true,
                ink,
                Center,
            );
        }
        for (i, a) in d.details.recent_alerts.iter().take(2).enumerate() {
            let top = y + 30. + i as f32 * 20.;
            let ink = if a.severity >= 2 { RED } else { AMBER };
            let label = if self.lang.is_en() && !a.summary.is_ascii() {
                use crate::live_telemetry::AlertKind::*;
                match a.kind {
                    TcpRst => "TCP RST",
                    TcpZeroWindow => "Zero window",
                    IcmpError => "ICMP error",
                    DnsError => "DNS error",
                    TlsAlert => "TLS alert",
                }
            } else {
                &a.summary
            };
            let endpoint = match a.app.as_deref().filter(|s| !s.is_empty()) {
                Some(app) => format!("{}  {}", friendly_process_name(app), a.endpoint),
                None => a.endpoint.clone(),
            };
            self.canvas.dot(26., top + 10., 2.5, ink);
            self.canvas
                .text([34., top, 94., 20.], label, 9.5, true, ink, Left);
            self.canvas
                .text([132., top, 199., 20.], &endpoint, 9.2, false, TEXT, Left);
            self.canvas.text(
                [332., top, 44., 20.],
                &format!("×{}", a.count.max(1)),
                9.,
                true,
                MUTED,
                Right,
            );
        }
    }
}

fn alert_text(details: &TelemetrySnapshot, dropped: u64, severe: bool, lang: Language) -> String {
    let e = &details.errors;
    let labels = [
        (e.tcp_rst, t(lang, "resets", "次连接重置")),
        (e.tcp_zero_win, t(lang, "zero windows", "次零窗口")),
        (e.icmp_err, t(lang, "ICMP errors", "次 ICMP 异常")),
        (e.dns_err, t(lang, "DNS errors", "次 DNS 异常")),
        (e.tls_alert, t(lang, "TLS alerts", "次 TLS 告警")),
        (dropped, t(lang, "drops", "次丢包")),
    ];
    let total = e
        .total()
        .max(
            details
                .total_warn_frames
                .saturating_add(details.total_error_frames),
        )
        .saturating_add(dropped)
        .max(1);
    let label = labels
        .into_iter()
        .find(|&(n, _)| n == total)
        .map(|(_, s)| s)
        .unwrap_or(t(lang, "alerts", "条告警"));
    let severity = if severe {
        t(lang, "Error", "异常")
    } else {
        t(lang, "Warning", "注意")
    };
    format!("{severity} · {total} {label}")
}
