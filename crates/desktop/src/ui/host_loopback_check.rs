//! Explicit, opt-in desktop ↔ host verification. The service must report
//! one allowed interface (lo) and an empty disposable session catalogue.
use super::*;

impl Run {
    pub(super) fn drive_host_loopback(
        &mut self,
        ctx: &egui::Context,
        remote: &mut crate::remote::Remote,
        view: Option<&mut Analyzer>,
    ) -> bool {
        let indexed = self.target == Target::IndexedLoopback;
        match self.step {
            Step::Local => self.click(ctx, Step::Connected, |s, p| s == "远端" && p.y < 60.),
            Step::Connected if remote.open && remote.lab_loopback_fresh(indexed) => {
                self.click(ctx, Step::Topology, |s, _| s == "开始监听");
            }
            Step::Topology => {
                let Some((id, n, true)) = remote.selected_source() else {
                    return true;
                };
                if n >= 100
                    && view.is_some_and(|v| {
                        if indexed {
                            v.viewport_provider
                                .as_ref()
                                .is_some_and(|p| p.is_remote_indexed() && p.viewport.is_some())
                                && v.paged_map.current().is_some()
                        } else {
                            v.session.packets.len() >= 10
                        }
                    })
                {
                    self.initial = n;
                    self.source = Some(id);
                    self.click(ctx, Step::Packets, |s, p| {
                        s.starts_with("报文") && p.y > 75.
                    });
                }
            }
            Step::Packets
                if view
                    .as_ref()
                    .is_some_and(|v| v.main_view == MainView::Packets) =>
            {
                self.click(ctx, Step::Detail, |s, p| s == "UDP" && p.y > 320.);
            }
            Step::Detail => {
                let Some(v) = view
                    .filter(|v| v.drawer_open && (v.drawer_alive || v.use_embedded_inspector()))
                else {
                    return true;
                };
                let (ordinal, bytes) = if indexed {
                    let Some(detail) = v.viewport_provider.as_ref().and_then(|p| p.detail.as_ref())
                    else {
                        return true;
                    };
                    (detail.row.packet_id, detail.raw.clone())
                } else {
                    let Some(i) = v.selected else { return true };
                    let Ok(raw) = v.session.raw(i) else {
                        return true;
                    };
                    (v.remote_packet_id(i), raw)
                };
                if !bytes.windows(8).any(|w| w == b"PA-SOAK-") {
                    return true;
                }
                self.ordinal = ordinal;
                self.raw = bytes;
                remote.lab_disconnect();
                self.next(Step::Offline);
            }
            Step::Offline if self.since.elapsed() > Duration::from_millis(1100) => {
                assert!(remote
                    .selected_source()
                    .is_some_and(|(id, _, online)| Some(id) == self.source && !online));
                remote.connect_now(ctx);
                self.next(Step::Rejoined);
            }
            Step::Rejoined => {
                let Some((id, n, true)) = remote.selected_source() else {
                    return true;
                };
                // The host harness sends exactly 512 datagrams on lo, then
                // waits for the desktop to stop. Check the sealed bytes too.
                if n >= 1024 && n > self.initial && remote.interactive_ready() {
                    // A short TCP control and unrelated loopback traffic may
                    // bring the counter to 1024 before the last UDP burst.
                    if indexed && self.count_before == 0 {
                        self.count_before = n;
                        self.since = Instant::now();
                        return true;
                    }
                    if indexed && self.since.elapsed() < Duration::from_millis(800) {
                        return true;
                    }
                    assert_eq!(Some(id), self.source);
                    self.resumed = n;
                    self.click(ctx, Step::Seal, |s, p| s == "停止监听" && p.y < 65.);
                }
            }
            Step::Seal if indexed && remote.selected_source_state() == Some("stopped") => {
                let (id, n, online) = remote.selected_source().unwrap();
                assert!(online && Some(id) == self.source && n >= self.resumed);
                let Some(v) = view else { return true };
                let Some(p) = v.viewport_provider.as_mut() else {
                    return true;
                };
                if p.through_id != n || !p.idle() {
                    return true;
                }
                self.sealed = n;
                p.recheck_indexed_remote_detail(self.ordinal);
                self.next(Step::VerifyOverview);
            }
            Step::VerifyOverview if indexed => {
                let Some(v) = view else { return true };
                let Some(p) = v.viewport_provider.as_ref() else {
                    return true;
                };
                let Some(d) = p.detail.as_ref() else {
                    return true;
                };
                assert_eq!(
                    (d.row.packet_id, d.raw.as_slice()),
                    (self.ordinal, self.raw.as_slice())
                );
                let (Some(count), _) = v.workbench_frame_counts() else {
                    return true;
                };
                assert_eq!(count as u64, self.sealed);
                assert!(count > p.rows.len());
                eprintln!(
                    "REMOTE_LOOPBACK verified range={} page={} bytes_equal=true",
                    count,
                    p.rows.len()
                );
                self.click(ctx, Step::Pinned, |s, _| {
                    s == "筛选" || s.starts_with("筛选 (")
                });
            }
            Step::Pinned if indexed && self.since.elapsed() > Duration::from_millis(420) => {
                let Some(v) = view else {
                    return true;
                };
                if !v.filter_panel_open {
                    return true;
                }
                let Some((_, header)) = targets(ctx)
                    .into_iter()
                    .find(|(text, _)| text == "高级筛选…")
                else {
                    return true;
                };
                // Use the visible facet, not a packet row or a synthetic
                // direct filter assignment.
                self.click(ctx, Step::Confirm, |s, p| {
                    s == "UDP" && p.y > header.y && p.y < header.y + 72.
                });
            }
            Step::Confirm if indexed => {
                let Some(v) = view else {
                    return true;
                };
                let Some(p) = v.viewport_provider.as_ref() else {
                    return true;
                };
                if !v.has_active_packet_filters() || !p.idle() {
                    return true;
                }
                let (Some(n), Some(total)) = v.workbench_frame_counts() else {
                    return true;
                };
                let label = format!(
                    "已筛选 {} / {} 帧 ({:.1}%)",
                    theme::grouped_u64(n as u64),
                    theme::grouped_u64(total as u64),
                    100. * n as f64 / total as f64
                );
                if !targets(ctx).iter().any(|(s, _)| s == &label) {
                    return true;
                }
                assert_eq!(total as u64, self.sealed);
                assert!((1024..total).contains(&n));
                assert!(n > p.rows.len() && !p.rows.is_empty());
                eprintln!(
                    "REMOTE_LOOPBACK filtered_udp={n} total={total} page={} label_match=true",
                    p.rows.len()
                );
                self.click(ctx, Step::Done, |s, p| s == "本机" && p.y < 60.);
            }
            Step::Seal if remote.selected_source_state() == Some("stopped") => {
                let Some(v) = view.filter(|v| v.remote_complete) else {
                    return true;
                };
                let (id, n, ok) = remote.selected_source().unwrap();
                assert!(ok && Some(id) == self.source && n >= self.resumed);
                self.sealed = n;
                assert_eq!(v.remote_committed_end(), n);
                let idx = self.ordinal.checked_sub(v.remote_packet_id(0)).unwrap() as usize;
                assert!(v.session.raw(idx).is_ok_and(|data| data == self.raw));
                self.click(ctx, Step::Done, |s, p| s == "本机" && p.y < 60.);
            }
            Step::Done if !remote.open => {
                eprintln!(
                    "REMOTE_LOOPBACK passed initial={} resumed={} sealed={} frame={} bytes={}",
                    self.initial,
                    self.resumed,
                    self.sealed,
                    self.ordinal,
                    self.raw.len()
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return false;
            }
            _ => {}
        }
        true
    }
}
