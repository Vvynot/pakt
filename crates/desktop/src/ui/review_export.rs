//! Copy or export exactly the evidence the user is looking at. The full
//! recording report remains a separate action with an explicit scope.
use super::*;
use inspector_ui::{escape_md_text as esc, AnalysisMode, ReportAction};

impl Analyzer {
    pub(in crate::analyzer) fn review_actions(&mut self, ui: &mut egui::Ui) {
        let tab = match self.diagnostics_mode {
            AnalysisMode::Connections => Tab::Flows,
            AnalysisMode::Transactions => Tab::Exchanges,
            _ => Tab::Notices,
        };
        let view = View {
            tab,
            page: self.review.positions[tab as usize],
        };
        let mut action = None;
        let mut whole = None;
        let ctx = ui.ctx().clone();
        let can_save = !self.analysis_report_export_pending();
        let can_copy = self.review.displayed(view).is_some();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            theme::Disclosure::new("报告", theme::metrics::Size::Compact).menu(ui, |ui| {
                theme::controls::menu_layout(ui, 5);
                if ui
                    .add_enabled(can_copy, theme::controls::menu_item("复制本页摘要"))
                    .clicked()
                {
                    action = Some(ReportAction::CopyReportMarkdown);
                    ui.close_menu();
                }
                if ui
                    .add_enabled(
                        can_copy && can_save,
                        theme::controls::menu_item("导出本页 Markdown…"),
                    )
                    .clicked()
                {
                    action = Some(ReportAction::ExportReportMarkdown);
                    ui.close_menu();
                }
                ui.separator();
                let scope = if self.selection.is_some() {
                    "选区"
                } else {
                    "整段录制"
                };
                let blocker = self.analysis_report_blocker();
                for (name, which, enabled) in [
                    (
                        format!("复制{scope}统计"),
                        ReportAction::CopyReportMarkdown,
                        true,
                    ),
                    (
                        format!("导出{scope}统计…"),
                        ReportAction::ExportReportMarkdown,
                        can_save,
                    ),
                ] {
                    if ui
                        .add_enabled(enabled && blocker.is_none(), theme::controls::menu_item(name))
                        .on_disabled_hover_text(blocker.as_deref().unwrap_or("正在导出"))
                        .clicked()
                    {
                        whole = Some(which);
                        ui.close_menu();
                    }
                }
            });
        });
        if let Some(action) = whole {
            self.handle_analysis_report_action(&ctx, action);
            return;
        }
        let Some((action, (key, page))) = action.zip(self.review.displayed(view)) else {
            return;
        };
        if !self.review_key().is_ok_and(|now| key.same_subject(&now)) {
            theme::push_toast(
                &ctx,
                theme::ToastKind::Warning,
                "范围已变更，请等本页更新后再试".to_owned(),
            );
            return;
        }
        let (kind, name) = self.viewed_source.heading();
        let rules = self
            .local_scope_filters()
            .map(|f| {
                if f.is_empty() {
                    String::new()
                } else {
                    packet_filter_ui::filter_label(&f)
                }
            })
            .unwrap_or_default();
        let md = markdown(&format!("{kind} · {name}"), &rules, &key.scope, page);
        self.submit_report(&ctx, action, AnalysisReport::Displayed(md));
    }
}
fn markdown(source: &str, rules: &str, s: &Scope, page: &Page) -> String {
    use std::fmt::Write;
    let c = &page.coverage;
    let title = match page.view.tab {
        Tab::Flows => "双向连接",
        Tab::Exchanges => "协议事务",
        Tab::Notices => "异常诊断",
    };
    let mut out = format!(
        "# {title} · 第 {} 页\n\n{}\n\n",
        page.view.page + 1,
        esc(source)
    );
    if !rules.is_empty() {
        let _ = writeln!(out, "- 筛选　{}", esc(rules));
    }
    let _=writeln!(out,"- 时段　[{}, {}) ns · Unix 时间\n- 录制段　{}\n- 已查至第 {} 帧，快照截至第 {} 帧\n- 匹配 {} 帧 · {} 字节 · {} 项",
        s.start_ns,s.end_ns,s.local_section.unwrap_or(0),c.checked,s.through_id,c.matched,c.bytes,page.total());
    if c.checked < s.through_id {
        out.push_str("- 分析尚在进行，本页只含已检查的记录\n")
    }
    if c.limited_state > 0 || c.withheld > 0 || c.skipped > 0 {
        let _ = writeln!(
            out,
            "- 关联受限 {} 次 · 未列出 {} 项 · 无原始字节 {} 帧",
            c.limited_state, c.withheld, c.skipped
        );
    }
    out.push('\n');
    if page.view.tab == Tab::Flows {
        out.push_str("同一接口与端点组合可能多次使用同一端口。方向以表中两端的顺序为准。\n\n| 协议 | 接口 | VLAN | A | B | A → B 字节 | B → A 字节 | 帧 | 首帧 / 末帧 | 握手帧 |\n|---|---:|---|---|---|---:|---:|---:|---|---|\n");
        for f in &page.flows {
            let handshake = f.handshake.map_or_else(
                || {
                    if f.handshakes > 1 {
                        format!("{} 次，见协议事务", f.handshakes)
                    } else {
                        "—".into()
                    }
                },
                |[a, b, c]| format!("#{a}, #{b}, #{c}"),
            );
            let domain = match f.key.vlan {
                Some(v) if !v.is_empty() => v.to_string(),
                Some(_) => "无标签".into(),
                None => "未区分".into(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | #{} / #{} | {} |",
                f.key.protocol.label(),
                f.key.interface,
                domain,
                esc(&f.key.a.to_string()),
                esc(&f.key.b.to_string()),
                f.bytes[0],
                f.bytes[1],
                f.frames(),
                f.first,
                f.last,
                handshake
            );
        }
    } else {
        out.push_str("| 观察 | 依据 | 间隔 (ns) | 原始帧 |\n|---|---|---:|---|\n");
        for e in &page.events {
            let frames = e
                .frames
                .iter()
                .map(|id| format!("#{id}"))
                .collect::<Vec<_>>()
                .join(" → ");
            let elapsed = e.elapsed_ns.map_or_else(|| "—".into(), |d| d.to_string());
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                esc(&e.summary),
                esc(&e.note),
                elapsed,
                frames
            );
        }
    }
    out
}

#[test]
fn partial_review_exposes_its_cutoff_and_escapes_values() {
    use protocol_analyzer_paged_history::review::{Event, Kind};
    let s = Scope {
        local_section: Some(3),
        through_id: 10,
        start_ns: 3,
        end_ns: 33,
        filter: Default::default(),
    };
    let mut page = Page {
        view: View {
            tab: Tab::Exchanges,
            page: 0,
        },
        ..Default::default()
    };
    page.coverage.checked = 8;
    page.events.push(Event {
        kind: Kind::Dns,
        summary: "foo|<script>\nbad".into(),
        note: String::new(),
        frames: vec![2, 7],
        elapsed_ns: Some(9),
    });
    let body = markdown("a|b", "", &s, &page);
    assert!(body.contains("#2 → #7") && body.contains("第 8 帧") && body.contains("第 10 帧"));
    assert!(body.contains("分析尚在进行") && !body.contains("<script>") && !body.contains("a|b"));
}
