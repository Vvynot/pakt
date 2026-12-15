use super::inspector_ui::AnalysisMode;
use super::Analyzer;
use crate::theme;
use eframe::egui::{self, Color32, FontId, Key, Pos2, Rect, Sense, Stroke, Vec2};

#[derive(Default)]
pub(super) struct State {
    pub open: bool,
    pub query: String,
    pub selected: usize,
    pub focus_input: bool,
    /// Number of frames preceding the loaded window. Zero for a full session.
    pub frame_id_offset: u64,
    previous_focus: Option<Option<egui::Id>>,
    composing: bool,
    paged_stream_available: Option<bool>,
}

impl State {
    #[allow(dead_code)]
    pub(super) fn open_fresh(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected = 0;
        self.focus_input = true;
        self.composing = false;
    }

    pub(super) fn close(&mut self) {
        self.open = false;
        self.focus_input = false;
        self.composing = false;
    }

    fn restore_focus(&mut self, ctx: &egui::Context) {
        if let Some(previous) = self.previous_focus.take() {
            ctx.memory_mut(|memory| {
                if let Some(id) = previous {
                    memory.request_focus(id);
                } else if let Some(id) = memory.focused() {
                    memory.surrender_focus(id);
                }
            });
        }
    }
}

pub(super) struct Context<'a> {
    pub frame_count: usize,
    pub has_analysis_report: bool,
    pub report_blocker: Option<&'a str>,
    pub report_export_pending: bool,
    pub has_selection: bool,
    pub can_follow_stream: bool,
    pub capturing: bool,
    pub live_mode: bool,
    pub is_remote: bool,
    pub inspector_embedded: bool,
    pub preview_frame: &'a dyn Fn(usize) -> Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Command {
    /// Zero-based index in the loaded window.
    JumpToFrame(usize),
    QuickFilter(String),
    StartCapture,
    StopCapture,
    FollowStream,
    #[allow(dead_code)]
    FilterFlow,
    CopyMarkdown,
    ExportMarkdown,
    SaveCapture,
    ExportSelection,
    ClearAllFilters,
    ToggleRemote,
    OpenSettings,
    ToggleRawBytes,
    ToggleInspectorEmbedded,
    ResetZoom,
    ToggleFollowLive,
    SwitchAnalysis(AnalysisMode),
    ShowTopology,
    SwitchToFilter,
    SwitchToPackets,
    ToggleFilterPanel,
    ToggleTimelineTracks,
}

impl Analyzer {
    pub(super) fn handle_view_shortcuts(&mut self, ctx: &egui::Context) {
        self.command_palette.paged_stream_available =
            self.viewport_provider.as_ref().map(|provider| {
                self.selected.is_some_and(|index| {
                    let id = index as u64 + 1;
                    provider
                        .detail
                        .as_ref()
                        .map(|detail| &detail.row)
                        .filter(|row| row.packet_id == id)
                        .or_else(|| provider.rows.iter().find(|row| row.packet_id == id))
                        .is_some_and(|row| super::packet_list::is_stream_protocol(&row.protocol))
                })
            });
        if self.workspace_keyboard_blocked(ctx) {
            return;
        }
        if let Some((_, command)) = VIEW_SHORTCUT_KEYS
            .iter()
            .find(|(key, _)| ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, *key)))
        {
            self.execute_palette_command(ctx, command.clone());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    title: String,
    subtitle: String,
    shortcut: Option<std::borrow::Cow<'static, str>>,
    command: Option<Command>,
}

struct CatalogItem {
    title: &'static str,
    subtitle: &'static str,
    aliases: &'static str,
    shortcut: Option<std::borrow::Cow<'static, str>>,
    command: Command,
}

const VIEW_SHORTCUT_KEYS: [(Key, Command); 3] = [
    (Key::Num1, Command::ShowTopology),
    (Key::Num2, Command::SwitchToPackets),
    (Key::Num3, Command::SwitchAnalysis(AnalysisMode::Diagnostics)),
];

fn view_shortcuts(lang: crate::i18n::Language) -> [CatalogItem; 3] {
    [
        CatalogItem {
            title: crate::i18n::t(lang, "Switch to Topology", "切换到拓扑"),
            subtitle: crate::i18n::t(
                lang,
                "View relationships among apps, endpoints, and remote hosts in scope",
                "查看当前范围内进程、端点与远端主机的通信关系",
            ),
            aliases: "analysis topology relations guanxi tuopu 分析 关系 拓扑",
            shortcut: Some(std::borrow::Cow::Borrowed("1")),
            command: Command::ShowTopology,
        },
        CatalogItem {
            title: crate::i18n::t(lang, "Switch to Packets", "切换到报文"),
            subtitle: crate::i18n::t(
                lang,
                "Browse individual packets in the current scope",
                "按逐条报文浏览当前范围",
            ),
            aliases: "analysis packets list baowen liebiao fenxi 分析 报文 列表",
            shortcut: Some(std::borrow::Cow::Borrowed("2")),
            command: Command::SwitchToPackets,
        },
        CatalogItem {
            title: crate::i18n::t(lang, "Switch to Diagnostics", "切换到连接与诊断"),
            subtitle: crate::i18n::t(
                lang,
                "Inspect retransmissions, checksum errors, truncation, and ARP conflicts",
                "查看重传、校验和异常、截断与 ARP 冲突",
            ),
            aliases: "analysis diagnostics errors warnings zhenduan 分析 诊断 异常 错误",
            shortcut: Some(std::borrow::Cow::Borrowed("3")),
            command: Command::SwitchAnalysis(AnalysisMode::Diagnostics),
        },
    ]
}

#[cfg(test)]
fn catalog(
    info: &Context<'_>,
    has_time_range: bool,
    paged_stream_available: Option<bool>,
) -> Vec<CatalogItem> {
    catalog_localized(
        crate::i18n::Language::ZhCn,
        info,
        has_time_range,
        paged_stream_available,
    )
}

fn catalog_localized(
    lang: crate::i18n::Language,
    info: &Context<'_>,
    has_time_range: bool,
    paged_stream_available: Option<bool>,
) -> Vec<CatalogItem> {
    let mut items = Vec::with_capacity(20);
    if !info.is_remote {
        if info.capturing {
            items.push(CatalogItem {
                title: crate::i18n::t(lang, "Stop Capture", "停止抓包"),
                subtitle: crate::i18n::t(
                    lang,
                    "Stop live capture and keep captured packets",
                    "结束当前实时采集并保留已有报文",
                ),
                aliases: "stop capture tingzhi zhuabao caiji 停止 抓包 采集",
                shortcut: None,
                command: Command::StopCapture,
            });
        } else {
            items.push(CatalogItem {
                title: crate::i18n::t(lang, "Start Capture", "开始抓包"),
                subtitle: crate::i18n::t(
                    lang,
                    "Start live packet capture on the selected interface",
                    "在当前接口启动实时抓包采集",
                ),
                aliases: "start capture record kaishi zhuabao caiji 开始 抓包 采集",
                shortcut: None,
                command: Command::StartCapture,
            });
        }
    }
    if paged_stream_available.unwrap_or(info.can_follow_stream) {
        let single_frame = paged_stream_available.is_some();
        items.push(CatalogItem {
            title: super::packet_list::stream_action_label_localized(lang, single_frame),
            subtitle: if single_frame {
                crate::i18n::t(
                    lang,
                    "Inspect TCP/UDP payload of the selected frame",
                    "在检视器中查看当前帧的 TCP/UDP 载荷",
                )
            } else {
                crate::i18n::t(
                    lang,
                    "Inspect reassembled TCP/UDP stream payload",
                    "在检视器中查看当前 TCP/UDP 会话重组载荷",
                )
            },
            aliases: "follow stream payload tcp udp zhuizong liu chongzu 追踪 流 重组 载荷",
            shortcut: None,
            command: Command::FollowStream,
        });
    }
    if info.has_selection {
        items.push(CatalogItem {
            title: crate::i18n::t(lang, "Toggle Raw Bytes (Hex)", "展开 / 收起原始字节 (Hex)"),
            subtitle: crate::i18n::t(
                lang,
                "Show or hide the Hex / ASCII byte pane in the inspector",
                "切换检视器底部的 Hex / ASCII 字节视图",
            ),
            aliases: "raw bytes hex ascii yuanshi zijie 原始 字节 十六进制",
            shortcut: Some("X".into()),
            command: Command::ToggleRawBytes,
        });
    }
    items.push(CatalogItem {
        title: if info.inspector_embedded {
            crate::i18n::t(lang, "Detach Inspector Window", "检视器切换为独立窗口")
        } else {
            crate::i18n::t(lang, "Dock Inspector in Main Window", "检视器嵌入主窗口")
        },
        subtitle: crate::i18n::t(
            lang,
            "Toggle between docked and floating inspector layout",
            "切换详情检视器的内嵌与独立窗口布局",
        ),
        aliases: "inspector embedded window dock jianshiqi qianru 检视器 嵌入 独立 窗口",
        shortcut: None,
        command: Command::ToggleInspectorEmbedded,
    });
    items.push(CatalogItem {
        title: crate::i18n::t(lang, "Reset Timeline Zoom", "重置时间轴缩放"),
        subtitle: crate::i18n::t(
            lang,
            "Restore the timeline window to the full capture range",
            "将主时间视窗恢复为完整采集范围",
        ),
        aliases: "reset zoom fit timeline chongzhi suofang 重置 缩放 时间轴 全览",
        shortcut: Some("0".into()),
        command: Command::ResetZoom,
    });
    if info.live_mode {
        items.push(CatalogItem {
            title: crate::i18n::t(lang, "Follow Live", "跟随最新"),
            subtitle: crate::i18n::t(
                lang,
                "Toggle automatic live scrolling on the timeline",
                "开启或暂停实时时间轴自动向右滚动",
            ),
            aliases: "follow live tail gensui zuixin shishi 跟随 实时 最新",
            shortcut: Some("L".into()),
            command: Command::ToggleFollowLive,
        });
    }
    items.push(CatalogItem {
        title: crate::i18n::t(lang, "Clear All Filters", "清空所有过滤条件"),
        subtitle: crate::i18n::t(
            lang,
            "Clear protocol, address, port, selection, and quick search filters",
            "清除协议、地址、端口、时间选区与快速搜索",
        ),
        aliases: "clear reset filter qingkong guolv shaixuan 清空 清除 重置 过滤 筛选",
        shortcut: None,
        command: Command::ClearAllFilters,
    });
    items.push(CatalogItem {
        title: crate::i18n::t(lang, "Toggle Filter Drawer", "展开 / 收起多维筛选面板"),
        subtitle: crate::i18n::t(
            lang,
            "Show or hide app, endpoint, and protocol filter facets",
            "切换应用、端点和协议等筛选选项的显示",
        ),
        aliases: "toggle filter panel facets shaixuan tiaojian 多维筛选 筛选 条件 面板",
        shortcut: None,
        command: Command::ToggleFilterPanel,
    });
    items.push(CatalogItem {
        title: crate::i18n::t(lang, "Toggle Timeline Multi-track", "展开 / 收起时间轴多轨对比"),
        subtitle: crate::i18n::t(
            lang,
            "Show or hide per-entity timeline tracks",
            "切换时间轴多条轨道的显示",
        ),
        aliases: "toggle timeline tracks comparison shijianzhou guidao 多轨对比 时间轴 轨道 多轨 对比",
        shortcut: None,
        command: Command::ToggleTimelineTracks,
    });
    let paged_local = paged_stream_available.is_some() && !info.is_remote;
    items.extend(view_shortcuts(lang).into_iter().map(|mut item| {
        if paged_local && item.command == Command::SwitchAnalysis(AnalysisMode::Diagnostics) {
            item.title = crate::i18n::t(lang, "Analysis: Capture Quality", "分析视图：捕获质量");
            item.subtitle = crate::i18n::t(
                lang,
                "View capture quality for the current paged range",
                "查看当前分页范围的捕获质量",
            );
        }
        item
    }));
    items.push(CatalogItem {
        title: if paged_local {
            crate::i18n::t(lang, "Analysis: Top Endpoints", "分析视图：主要端点")
        } else {
            crate::i18n::t(lang, "Analysis: Connections", "分析视图：双向连接")
        },
        subtitle: if paged_local {
            crate::i18n::t(
                lang,
                "View top endpoints in the current paged range",
                "查看当前分页范围的主要端点",
            )
        } else {
            crate::i18n::t(
                lang,
                "View active TCP/UDP flows, handshake latency, and retransmissions",
                "查看活跃 TCP/UDP 连接、三次握手耗时与重传统计",
            )
        },
        aliases: "analysis connections flows lianjie huihua 分析 连接 会话 流",
        shortcut: None,
        command: Command::SwitchAnalysis(AnalysisMode::Connections),
    });
    items.push(CatalogItem {
        title: if paged_local {
            crate::i18n::t(lang, "Analysis: Protocol Mix", "分析视图：协议分布")
        } else {
            crate::i18n::t(lang, "Analysis: Transactions", "分析视图：协议事务")
        },
        subtitle: if paged_local {
            crate::i18n::t(
                lang,
                "View protocol breakdown in the current paged range",
                "查看当前分页范围的协议分布",
            )
        } else {
            crate::i18n::t(
                lang,
                "View DNS, HTTP, TLS, and ICMP request/response transactions",
                "查看 DNS、HTTP、TLS、ICMP 等请求响应事务",
            )
        },
        aliases: "analysis transactions dns http tls shiwu 分析 事务",
        shortcut: None,
        command: Command::SwitchAnalysis(AnalysisMode::Transactions),
    });
    items.push(CatalogItem {
        title: crate::i18n::t(lang, "Save Capture…", "另存抓包…"),
        subtitle: crate::i18n::t(
            lang,
            "Save full capture in original format (PCAPNG for local live captures)",
            "按原格式另存完整抓包，本机实时采集保存为 PCAPNG",
        ),
        aliases: "save capture pcap pcapng baocun 保存 捕获 文件 另存 抓包",
        shortcut: Some(theme::shortcut_label("S").into()),
        command: Command::SaveCapture,
    });
    if has_time_range || info.frame_count > 0 {
        items.push(CatalogItem {
            title: crate::i18n::t(lang, "Export Selection / Filtered…", "导出选区 / 筛选报文…"),
            subtitle: crate::i18n::t(
                lang,
                "Export the current time selection or filtered packets as PCAPNG",
                "将当前时间选区或筛选结果导出为 PCAPNG",
            ),
            aliases: "export selection filtered pcap daochu xuanqu 导出 选区 筛选",
            shortcut: None,
            command: Command::ExportSelection,
        });
    }
    if info.has_analysis_report {
        items.push(CatalogItem {
            title: crate::i18n::t(lang, "Copy Analysis Summary", "复制分析摘要"),
            subtitle: crate::i18n::t(
                lang,
                "Copy Markdown analysis summary for the current scope",
                "复制当前范围的 Markdown 分析摘要",
            ),
            aliases: "copy markdown report md fuzhi 复制 摘要 报告",
            shortcut: None,
            command: Command::CopyMarkdown,
        });
        items.push(CatalogItem {
            title: crate::i18n::t(
                lang,
                "Export Analysis Report (Markdown)…",
                "导出分析报告（Markdown）…",
            ),
            subtitle: crate::i18n::t(
                lang,
                "Export Markdown analysis summary for the current scope",
                "导出当前范围的 Markdown 分析摘要",
            ),
            aliases: "export markdown report md baogao 导出 报告",
            shortcut: None,
            command: Command::ExportMarkdown,
        });
    }
    items.push(CatalogItem {
        title: if info.is_remote {
            crate::i18n::t(lang, "Switch to Local Workbench", "切换回本地工作台")
        } else {
            crate::i18n::t(lang, "Switch to Remote", "切换到远端")
        },
        subtitle: crate::i18n::t(
            lang,
            "Switch between local and remote capture",
            "在本地与远端采集之间切换",
        ),
        aliases: "remote local agent node yuancheng bendi 远程 远端 节点 本地",
        shortcut: None,
        command: Command::ToggleRemote,
    });
    items.push(CatalogItem {
        title: crate::i18n::t(lang, "Open Settings…", "打开设置…"),
        subtitle: crate::i18n::t(
            lang,
            "Configure capture interface, retention policies, and display preferences",
            "配置抓包接口、存储保留策略与界面偏好",
        ),
        aliases: "settings preferences config shezhi pianhao 设置 偏好 配置",
        shortcut: None,
        command: Command::OpenSettings,
    });
    items
}

/// Parses an absolute frame number into a zero-based index in the loaded window.
fn parse_frame_jump_with_offset(query: &str, frame_count: usize, offset: u64) -> Option<usize> {
    let trimmed = query.trim();
    let digits = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let position = digits.parse::<u64>().ok()?.checked_sub(offset)?;
    let index = usize::try_from(position.checked_sub(1)?).ok()?;
    (index < frame_count).then_some(index)
}

#[cfg(test)]
fn frame_range_hint(frame_count: usize, offset: u64) -> Option<String> {
    frame_range_hint_localized(crate::i18n::Language::ZhCn, frame_count, offset)
}

fn frame_range_hint_localized(
    lang: crate::i18n::Language,
    frame_count: usize,
    offset: u64,
) -> Option<String> {
    if frame_count == 0 {
        None
    } else if offset == 0 {
        Some(if lang.is_en() {
            format!("{} frames total", theme::grouped_u64(frame_count as u64))
        } else {
            format!("共 {} 帧", theme::grouped_u64(frame_count as u64))
        })
    } else {
        let first = offset.checked_add(1)?;
        let last = offset.saturating_add(frame_count as u64);
        Some(format!("#{first}..#{last}"))
    }
}

/// Ordered subsequence fuzzy score for a single lowercase token against a lowercase haystack.
fn fuzzy_token_score(token: &str, haystack: &str) -> Option<i32> {
    if token.is_empty() {
        return Some(0);
    }
    if haystack.starts_with(token) {
        return Some(120 + token.chars().count() as i32 * 4);
    }
    if let Some(pos) = haystack.find(token) {
        let boundary_bonus = if pos == 0
            || haystack[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| !c.is_alphanumeric())
        {
            24
        } else {
            0
        };
        return Some(80 + boundary_bonus - (pos.min(40) as i32));
    }
    // Fallback: ordered character subsequence match.
    let mut needle = token.chars();
    let mut current = needle.next()?;
    let mut score = 20i32;
    let mut prev_match_idx: Option<usize> = None;
    let mut prev_char: Option<char> = None;
    for (idx, ch) in haystack.chars().enumerate() {
        if ch == current {
            if prev_match_idx.is_some_and(|p| p + 1 == idx) {
                score += 10;
            }
            if prev_char.is_none_or(|c| !c.is_alphanumeric()) {
                score += 8;
            }
            prev_match_idx = Some(idx);
            if let Some(next) = needle.next() {
                current = next;
            } else {
                return Some(score);
            }
        }
        prev_char = Some(ch);
    }
    None
}

fn score_item(tokens: &[String], item: &CatalogItem) -> Option<i32> {
    let title = item.title.to_lowercase();
    let subtitle = item.subtitle.to_lowercase();
    let aliases = item.aliases.to_lowercase();
    let mut total = 0i32;
    for token in tokens {
        let best = [
            fuzzy_token_score(token, &title).map(|s| s + 40),
            fuzzy_token_score(token, &aliases).map(|s| s + 15),
            fuzzy_token_score(token, &subtitle),
        ]
        .into_iter()
        .flatten()
        .max()?;
        total += best;
    }
    Some(total)
}

#[cfg(test)]
fn ranked_entries(query: &str, info: &Context<'_>, frame_id_offset: u64) -> Vec<Entry> {
    ranked_entries_for_scope(
        crate::i18n::Language::ZhCn,
        query,
        info,
        frame_id_offset,
        false,
        None,
    )
}

fn ranked_entries_for_scope(
    lang: crate::i18n::Language,
    query: &str,
    info: &Context<'_>,
    frame_id_offset: u64,
    has_time_range: bool,
    paged_stream_available: Option<bool>,
) -> Vec<Entry> {
    let trimmed = query.trim();
    let items = catalog_localized(lang, info, has_time_range, paged_stream_available);
    let entry = |item: CatalogItem| {
        let blocker = match item.command {
            Command::CopyMarkdown => info.report_blocker,
            Command::ExportMarkdown => info.report_blocker.or(info.report_export_pending.then_some(
                crate::i18n::t(lang, "Exporting Markdown report…", "正在导出 Markdown 报告…"),
            )),
            _ => None,
        };
        Entry {
            title: item.title.to_owned(),
            subtitle: blocker.unwrap_or(item.subtitle).to_owned(),
            shortcut: item.shortcut,
            command: blocker.is_none().then_some(item.command),
        }
    };
    if trimmed.is_empty() {
        return items.into_iter().map(entry).collect();
    }

    let mut results = Vec::new();
    // 1. Direct frame jump within the loaded window.
    if let Some(idx) = parse_frame_jump_with_offset(trimmed, info.frame_count, frame_id_offset) {
        let frame_no = frame_id_offset + idx as u64 + 1;
        let subtitle = (info.preview_frame)(idx)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if lang.is_en() {
                    format!("Locate and inspect frame #{frame_no}")
                } else {
                    format!("定位并检视第 {frame_no} 条报文")
                }
            });
        results.push(Entry {
            title: if lang.is_en() {
                format!("Jump to Frame #{frame_no}")
            } else {
                format!("跳转到帧 #{frame_no}")
            },
            subtitle,
            shortcut: Some("Enter".into()),
            command: Some(Command::JumpToFrame(idx)),
        });
    }

    if trimmed.starts_with('#') {
        return if results.is_empty() {
            let subtitle = if info.frame_count == 0 {
                crate::i18n::t(lang, "No packets available to jump to", "当前没有可跳转的报文")
                    .into()
            } else {
                let first = frame_id_offset.saturating_add(1);
                let last = frame_id_offset.saturating_add(info.frame_count as u64);
                if lang.is_en() {
                    format!("Enter a frame number in range (#{first}–#{last})")
                } else {
                    format!("请输入当前帧号范围内的整数（#{first}–#{last}）")
                }
            };
            vec![Entry {
                title: crate::i18n::t(lang, "Enter a valid frame number", "请输入有效帧号").into(),
                subtitle,
                shortcut: None,
                command: None,
            }]
        } else {
            results
        };
    }

    // 2. Fuzzy-matched built-in commands.
    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .map(str::to_lowercase)
        .filter(|t| !t.is_empty())
        .collect();
    let mut scored: Vec<(i32, usize, CatalogItem)> = items
        .into_iter()
        .enumerate()
        .filter_map(|(order, item)| score_item(&tokens, &item).map(|score| (score, order, item)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    results.extend(scored.into_iter().map(|(_, _, item)| entry(item)));

    // 3. Non-empty query fallback: quick filter.
    results.push(Entry {
        title: if lang.is_en() {
            format!("Quick Filter Packets: {trimmed}")
        } else {
            format!("快速筛选报文：{trimmed}")
        },
        subtitle: crate::i18n::t(
            lang,
            "Filter packet list by protocol, address, port, or keyword",
            "按协议、地址、端口或关键字过滤当前报文列表",
        )
        .to_owned(),
        shortcut: None,
        command: Some(Command::QuickFilter(trimmed.to_owned())),
    });

    results
}

pub(super) fn show_with_time_range(
    ctx: &egui::Context,
    state: &mut State,
    info: &Context<'_>,
    reduced_motion: bool,
    has_time_range: bool,
) -> Option<Command> {
    if !state.open {
        state.restore_focus(ctx);
    } else if state.previous_focus.is_none() {
        state.previous_focus = Some(ctx.memory(|memory| memory.focused()));
        state.focus_input = true;
    }
    let presence = theme::animate_presence(
        ctx,
        egui::Id::new("command-palette-presence"),
        state.open,
        theme::MOTION_FAST_SECS,
        reduced_motion,
    );
    if !state.open && presence <= 0.0 {
        return None;
    }

    let mut executed = None;
    let mut navigated_by_key = false;
    let screen = ctx.screen_rect();
    let scrim_alpha = (60.0 * presence).round().clamp(0.0, 255.0) as u8;
    let area_id = egui::Id::new("command-palette");
    let input_id = area_id.with("search");
    let row_id = |index| area_id.with(("result", index));
    let paged_stream_available = state
        .paged_stream_available
        .or_else(|| super::timeline_ui::remote_timeline_frame(ctx).map(|_| info.can_follow_stream));
    let card_width = (screen.width() - 32.0).clamp(1.0, 560.0);
    let card_left = screen.center().x - card_width * 0.5;
    let card_top =
        screen.top() + (screen.height() * 0.16).clamp(36.0, 140.0) - (1.0 - presence) * 8.0;
    let shadow_alpha = (54.0 * presence).round().clamp(0.0, 255.0) as u8;

    let area = egui::Area::new(area_id)
        .order(egui::Order::Foreground)
        .fixed_pos(Pos2::new(card_left, card_top))
        .default_size(Vec2::new(card_width, 220.0))
        .sense(Sense::hover())
        .movable(false)
        .fade_in(false)
        .interactable(state.open);
    let layer = area.layer();
    area.show(ctx, |ui| {
        let mut backdrop = ui.new_child(
            egui::UiBuilder::new()
                .id_salt("backdrop")
                .sense(Sense::CLICK | Sense::DRAG)
                .max_rect(screen),
        );
        backdrop.set_min_size(screen.size());
        backdrop
            .painter()
            .rect_filled(screen, 0.0, Color32::from_black_alpha(scrim_alpha));
        let backdrop_clicked = backdrop.response().clicked_by(egui::PointerButton::Primary);
        ui.set_width(card_width);
        ui.set_max_width(card_width);
        let focus_input = state.open
            && ctx
                .memory(|m| (state.focus_input || m.focused().is_none()) && !m.has_focus(input_id));
        let mut composition_frame = state.composing;
        if state.open
            && (focus_input
                || ctx.memory(|m| m.has_focus(input_id) || m.had_focus_last_frame(input_id)))
        {
            ctx.input(|input| {
                for event in &input.events {
                    match event {
                        egui::Event::Ime(egui::ImeEvent::Preedit(text)) => {
                            composition_frame = true;
                            state.composing = !text.is_empty();
                        }
                        egui::Event::Ime(egui::ImeEvent::Commit(_) | egui::ImeEvent::Disabled) => {
                            composition_frame = true;
                            state.composing = false;
                        }
                        _ => {}
                    }
                }
            });
        }
        if state.open
            && (focus_input
                || (composition_frame
                    && ctx.memory(|m| m.had_focus_last_frame(input_id) && m.focused().is_none())))
        {
            ctx.memory_mut(|memory| memory.request_focus(input_id));
        }
        let tab = if state.open && !composition_frame && ui.is_visible() {
            ctx.input_mut(|input| {
                if input.consume_key(egui::Modifiers::SHIFT, Key::Tab) {
                    Some(false)
                } else {
                    input
                        .consume_key(egui::Modifiers::NONE, Key::Tab)
                        .then_some(true)
                }
            })
        } else {
            None
        };
        // A newly focused widget cannot lock Tab until its next egui pass.
        // Apply the palette's focus after all its widgets have registered.
        let tab_origin = tab.and_then(|_| {
            ctx.memory_mut(|memory| {
                let id = memory.focused()?;
                memory.surrender_focus(id);
                Some(id)
            })
        });
        let mut tab_focus = None;
        let focus_filter = egui::EventFilter {
            tab: true,
            horizontal_arrows: true,
            vertical_arrows: true,
            escape: true,
            ..Default::default()
        };
        egui::Frame::new()
            .fill(theme::CANVAS)
            .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
            .corner_radius(14.0)
            .shadow(egui::epaint::Shadow {
                offset: [0, 12],
                blur: 32,
                spread: 0,
                color: Color32::from_black_alpha(shadow_alpha),
            })
            .inner_margin(egui::Margin::ZERO)
            .show(ui, |ui| {
                ui.set_width(card_width);
                // Search header bar
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            egui::Frame::new()
                                .fill(theme::PANEL)
                                .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
                                .corner_radius(5.0)
                                .inner_margin(egui::Margin::symmetric(6, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(theme::shortcut_label("K"))
                                            .font(FontId::proportional(11.0))
                                            .color(theme::MUTED),
                                    );
                                });
                            let lang = crate::i18n::current(ctx);
                            let edit_resp = ui.add(
                                crate::theme::metrics::Size::Regular.field(&mut state.query)
                                    .id(input_id)
                                    .return_key(None)
                                    .hint_text(crate::i18n::t(
                                        lang,
                                        "Type #frame to jump, filter (tcp / :443 / IP), or a command…",
                                        "输入 #帧号 跳转、过滤条件（tcp / :443 / IP）或命令…",
                                    ))
                                    .desired_width(f32::INFINITY)
                                    .font(FontId::proportional(14.5))
                                    .frame(false),
                            );
                            if focus_input && !ui.is_visible() {
                                edit_resp.request_focus();
                            }
                            if ui.is_visible() {
                                state.focus_input = false;
                            }
                            if edit_resp.has_focus() {
                                ui.memory_mut(|m| m.set_focus_lock_filter(input_id, focus_filter));
                            } else if edit_resp.lost_focus() && !composition_frame {
                                state.composing = false;
                            }
                            if edit_resp.changed() {
                                state.selected = 0;
                            }
                        });
                    });

                let lang = crate::i18n::current(ctx);
                let entries = ranked_entries_for_scope(
                    lang,
                    &state.query,
                    info,
                    state.frame_id_offset,
                    has_time_range,
                    paged_stream_available,
                );
                state.selected = state.selected.min(entries.len().saturating_sub(1));
                let executable = |index: usize| entries[index].command.is_some();
                let focused_row = ctx.memory(|memory| {
                    let focused = if tab.is_some() {
                        tab_origin
                    } else {
                        memory.focused()
                    };
                    (0..entries.len())
                        .find(|&index| executable(index) && focused == Some(row_id(index)))
                });
                if let Some(index) = focused_row {
                    state.selected = index;
                }
                if backdrop_clicked {
                    state.close();
                } else if state.open && !composition_frame {
                    let (close, down, up, enter) = ctx.input_mut(|input| {
                        (
                            input.consume_key(egui::Modifiers::NONE, Key::Escape)
                                || input.consume_key(egui::Modifiers::COMMAND, Key::K)
                                || input.consume_key(egui::Modifiers::CTRL, Key::K),
                            input.consume_key(egui::Modifiers::NONE, Key::ArrowDown),
                            input.consume_key(egui::Modifiers::NONE, Key::ArrowUp),
                            input.consume_key(egui::Modifiers::NONE, Key::Enter),
                        )
                    });
                    if close {
                        state.close();
                    } else if let Some(forward) = tab {
                        let next = if forward {
                            (focused_row.map_or(0, |index| index + 1)..entries.len())
                                .find(|&index| executable(index))
                        } else {
                            (0..focused_row.unwrap_or(entries.len()))
                                .rfind(|&index| executable(index))
                        };
                        tab_focus = Some(next.map_or(input_id, row_id));
                        if let Some(index) = next {
                            state.selected = index;
                            navigated_by_key = true;
                        }
                    } else if enter
                        && (focus_input
                            || focused_row.is_some()
                            || ctx.memory(|m| m.has_focus(input_id)))
                    {
                        executed = entries
                            .get(state.selected)
                            .and_then(|entry| entry.command.clone());
                        if executed.is_some() {
                            state.close();
                        }
                    } else if (down || up) && entries.len() > 1 {
                        state.selected = if down {
                            (state.selected + 1) % entries.len()
                        } else {
                            state.selected.checked_sub(1).unwrap_or(entries.len() - 1)
                        };
                        if focused_row.is_some() {
                            ctx.memory_mut(|m| m.request_focus(row_id(state.selected)));
                        }
                        navigated_by_key = true;
                    }
                } else if state.open && composition_frame {
                    // TextEdit has already processed this pass's IME events.
                    ctx.input_mut(|input| {
                        for key in [Key::Enter, Key::Escape, Key::ArrowUp, Key::ArrowDown] {
                            input.consume_key(egui::Modifiers::NONE, key);
                        }
                    });
                }

                let (sep_rect, _) =
                    ui.allocate_exact_size(Vec2::new(card_width, 1.0), Sense::hover());
                ui.painter().hline(
                    sep_rect.x_range(),
                    sep_rect.center().y,
                    Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
                );

                // Result rows
                let max_list_height = (screen.height() * 0.48).clamp(180.0, 340.0);
                egui::ScrollArea::vertical()
                    .id_salt("command-palette-results")
                    .drag_to_scroll(false)
                    .max_height(max_list_height)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.add_space(4.0);
                        for (index, entry) in entries.iter().enumerate() {
                            let enabled = state.open && entry.command.is_some();
                            let is_selected = enabled && index == state.selected;
                            let (_, row_rect) = ui.allocate_space(Vec2::new(card_width, 42.0));
                            let row_resp = ui.interact(
                                row_rect,
                                row_id(index),
                                if enabled {
                                    Sense::click()
                                } else {
                                    Sense::hover()
                                },
                            );
                            if enabled {
                                row_resp.widget_info(|| {
                                    egui::WidgetInfo::selected(
                                        egui::WidgetType::SelectableLabel,
                                        true,
                                        is_selected,
                                        &entry.title,
                                    )
                                });
                            }
                            if row_resp.has_focus() {
                                ui.memory_mut(|m| {
                                    m.set_focus_lock_filter(row_resp.id, focus_filter)
                                });
                            }
                            if is_selected && navigated_by_key {
                                row_resp.scroll_to_me(Some(egui::Align::Center));
                            }
                            let painter = ui.painter_at(row_rect);
                            let highlight_rect = row_rect.shrink2(Vec2::new(8.0, 1.5));
                            let bg = if is_selected {
                                theme::SELECTION
                            } else if enabled && row_resp.hovered() {
                                theme::ROLL_OVER
                            } else {
                                Color32::TRANSPARENT
                            };
                            if bg != Color32::TRANSPARENT {
                                painter.rect_filled(highlight_rect, 7.0, bg);
                            }
                            if is_selected {
                                let bar = Rect::from_min_max(
                                    Pos2::new(highlight_rect.left() + 2.0, highlight_rect.top() + 7.0),
                                    Pos2::new(
                                        highlight_rect.left() + 4.5,
                                        highlight_rect.bottom() - 7.0,
                                    ),
                                );
                                painter.rect_filled(bar, 1.25, theme::ACCENT);
                            }

                            if row_resp.has_focus() {
                                theme::focus(&painter, highlight_rect);
                            }
                            let mut right_edge = row_rect.right() - 16.0;
                            if let Some(shortcut) = entry.shortcut.as_deref() {
                                let key_font = FontId::proportional(11.0);
                                let key_galley = painter.layout_no_wrap(
                                    shortcut.to_owned(),
                                    key_font,
                                    theme::MUTED,
                                );
                                let pill_w = key_galley.size().x + 12.0;
                                let pill_h = 20.0;
                                let pill_rect = Rect::from_min_size(
                                    Pos2::new(
                                        right_edge - pill_w,
                                        row_rect.center().y - pill_h * 0.5,
                                    ),
                                    Vec2::new(pill_w, pill_h),
                                );
                                painter.rect_filled(pill_rect, 5.0, theme::PANEL);
                                painter.rect_stroke(
                                    pill_rect,
                                    5.0,
                                    Stroke::new(1.0_f32, theme::HAIRLINE),
                                    egui::StrokeKind::Inside,
                                );
                                painter.galley(
                                    Pos2::new(
                                        pill_rect.center().x - key_galley.size().x * 0.5,
                                        pill_rect.center().y - key_galley.size().y * 0.5,
                                    ),
                                    key_galley,
                                    theme::MUTED,
                                );
                                right_edge = pill_rect.left() - 10.0;
                            }

                            let text_left = row_rect.left() + 20.0;
                            let title_rect = Rect::from_min_max(
                                Pos2::new(text_left, row_rect.top() + 5.0),
                                Pos2::new(right_edge, row_rect.top() + 23.0),
                            );
                            let sub_rect = Rect::from_min_max(
                                Pos2::new(text_left, row_rect.top() + 22.0),
                                Pos2::new(right_edge, row_rect.bottom() - 4.0),
                            );
                            theme::line(
                                &painter,
                                title_rect,
                                &entry.title,
                                FontId::proportional(13.5),
                                if is_selected {
                                    theme::ACCENT_STRONG
                                } else {
                                    theme::INK
                                },
                                egui::Align::Min,
                            );
                            theme::line(
                                &painter,
                                sub_rect,
                                &entry.subtitle,
                                FontId::proportional(11.5),
                                theme::MUTED,
                                egui::Align::Min,
                            );

                            if enabled
                                && row_resp
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                            {
                                executed = entry.command.clone();
                                state.close();
                            }
                        }
                        ui.add_space(4.0);
                    });

                // Footer micro-hint
                let (foot_sep, _) =
                    ui.allocate_exact_size(Vec2::new(card_width, 1.0), Sense::hover());
                ui.painter().hline(
                    foot_sep.x_range(),
                    foot_sep.center().y,
                    Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
                );
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .corner_radius(egui::CornerRadius {
                        nw: 0,
                        ne: 0,
                        sw: 14,
                        se: 14,
                    })
                    .inner_margin(egui::Margin::symmetric(16, 7))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let hints = if lang.is_en() {
                                ["↑↓ Select", "Tab Focus", "Enter Run", "Esc Close"]
                            } else {
                                ["↑↓ 选择", "Tab 切换焦点", "Enter 执行", "Esc 关闭"]
                            };
                            for hint in hints {
                                ui.label(egui::RichText::new(hint).size(11.0).color(theme::MUTED));
                            }
                            if let Some(hint) = frame_range_hint_localized(
                                lang,
                                info.frame_count,
                                state.frame_id_offset,
                            ) {
                                ui.label(egui::RichText::new(hint).size(11.0).color(theme::MUTED));
                            }
                        });
                    });
            });
        if let Some(id) = tab_focus.filter(|_| state.open) {
            ctx.memory_mut(|memory| {
                memory.request_focus(id);
                memory.set_focus_lock_filter(id, focus_filter);
            });
            ctx.request_repaint();
        }
    });

    if state.open {
        // The workbench sees this modal on the next pass and leaves Escape to the palette.
        ctx.memory_mut(|m| m.set_modal_layer(layer));
    } else {
        state.restore_focus(ctx);
    }
    executed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_context<'a>(
        frame_count: usize,
        preview: &'a dyn Fn(usize) -> Option<String>,
    ) -> Context<'a> {
        Context {
            frame_count,
            has_analysis_report: frame_count > 0,
            report_blocker: None,
            report_export_pending: false,
            has_selection: true,
            can_follow_stream: true,
            capturing: false,
            live_mode: true,
            is_remote: false,
            inspector_embedded: true,
            preview_frame: preview,
        }
    }

    #[test]
    fn export_availability_uses_time_range_or_session_instead_of_selected_packet() {
        let preview = |_| None;
        let mut ctx = sample_context(0, &preview);
        let commands = |info: &Context<'_>, has_time_range| {
            catalog(info, has_time_range, None)
                .into_iter()
                .map(|item| item.command)
                .collect::<Vec<_>>()
        };
        assert!(!commands(&ctx, false).contains(&Command::ExportSelection));
        assert!(!commands(&ctx, false).contains(&Command::ExportMarkdown));
        assert!(commands(&ctx, true).contains(&Command::ExportSelection));
        assert!(!commands(&ctx, true).contains(&Command::ExportMarkdown));
        ctx.has_selection = false;
        ctx.frame_count = 10;
        assert!(commands(&ctx, false).contains(&Command::ExportSelection));
        assert!(!commands(&ctx, false).contains(&Command::ExportMarkdown));
        ctx.has_analysis_report = true;
        assert!(commands(&ctx, false).contains(&Command::ExportMarkdown));
    }

    #[test]
    fn workbench_toggles_are_searchable_without_reusing_follow_stream_shortcut() {
        let info = sample_context(20, &|_| None);
        let filter = &ranked_entries("多维筛选", &info, 0)[0];
        assert_eq!(filter.command, Some(Command::ToggleFilterPanel));
        assert!(filter.shortcut.is_none());
        assert_eq!(
            ranked_entries("多轨对比", &info, 0)[0].command,
            Some(Command::ToggleTimelineTracks)
        );
        assert!(!catalog(&info, false, None)
            .iter()
            .any(|item| { item.command == Command::SwitchAnalysis(AnalysisMode::Processes) }));
    }

    #[test]
    fn view_badges_switch_the_workspace_and_leave_other_shortcuts_to_their_owners() {
        use super::super::MainView;

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let mut info = sample_context(20, &|_| None);
        for capturing in [false, true] {
            info.capturing = capturing;
            assert!(catalog(&info, false, None)
                .iter()
                .all(|item| !matches!(item.shortcut.as_deref(), Some("Space" | "F"))));
        }
        assert_eq!(
            ranked_entries("跟随最新", &info, 0)[0].shortcut.as_deref(),
            Some("L")
        );
        let render_key = |app: &mut Analyzer, key| {
            let _ = ctx.run(
                egui::RawInput {
                    events: vec![egui::Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    }],
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
                },
            );
        };
        for (key, title, badge, view) in [
            (Key::Num2, "切换到报文", "2", MainView::Packets),
            (Key::Num1, "切换到拓扑", "1", MainView::Topology),
            (Key::Num3, "切换到连接与诊断", "3", MainView::Diagnostics),
        ] {
            let entries = ranked_entries(title, &info, 0);
            assert_eq!(entries[0].title, title);
            assert_eq!(entries[0].shortcut.as_deref(), Some(badge));
            render_key(&mut app, key);
            assert!(app.main_view == view);
        }
        app.command_palette.open_fresh();
        render_key(&mut app, Key::Num1);
        assert!(app.main_view == MainView::Diagnostics);
    }

    #[test]
    fn frame_jump_parses_hash_and_plain_digits_with_preview() {
        let preview = |idx: usize| Some(format!("TCP 10.0.0.1:443 → 10.0.0.2:50000 (idx={idx})"));
        let info = sample_context(2000, &preview);

        let hash_entries = ranked_entries("#1234", &info, 0);
        assert_eq!(hash_entries[0].command, Some(Command::JumpToFrame(1233)));
        assert_eq!(hash_entries[0].title, "跳转到帧 #1234");
        assert!(hash_entries[0].subtitle.contains("idx=1233"));

        let plain_entries = ranked_entries("42", &info, 0);
        assert_eq!(plain_entries[0].command, Some(Command::JumpToFrame(41)));
        assert_eq!(plain_entries[0].title, "跳转到帧 #42");

        // Out-of-bounds numbers must NOT produce JumpToFrame
        let zero_entries = ranked_entries("#0", &info, 0);
        assert!(zero_entries
            .iter()
            .all(|e| !matches!(e.command, Some(Command::JumpToFrame(_)))));

        let over_entries = ranked_entries("2001", &info, 0);
        assert!(over_entries
            .iter()
            .all(|e| !matches!(e.command, Some(Command::JumpToFrame(_)))));
    }

    #[test]
    fn remote_tail_frame_jump_uses_absolute_numbers_and_local_preview_indices() {
        let info = sample_context(5_000, &|index| Some(format!("idx={index}")));
        let offset = 195_000;
        for (query, index, number) in [
            ("#195001", 0, 195_001),
            ("195001", 0, 195_001),
            ("#200000", 4_999, 200_000),
        ] {
            let entries = ranked_entries(query, &info, offset);
            assert_eq!(entries[0].command, Some(Command::JumpToFrame(index)));
            assert_eq!(entries[0].title, format!("跳转到帧 #{number}"));
            assert_eq!(entries[0].subtitle, format!("idx={index}"));
        }
        for query in ["#1", "#195000", "#200001"] {
            assert!(ranked_entries(query, &info, offset)
                .iter()
                .all(|entry| !matches!(entry.command, Some(Command::JumpToFrame(_)))));
        }
        assert_eq!(
            frame_range_hint(info.frame_count, offset).as_deref(),
            Some("#195001..#200000")
        );
        assert_eq!(
            parse_frame_jump_with_offset("#18446744073709551615", 1, u64::MAX - 1),
            Some(0)
        );
        assert_eq!(
            parse_frame_jump_with_offset("#18446744073709551616", 1, u64::MAX - 1),
            None
        );
    }

    #[test]
    fn fuzzy_matching_supports_chinese_and_english_commands() {
        let preview = |_: usize| None;
        let info = sample_context(100, &preview);

        let md_cn = ranked_entries("导出报告", &info, 0);
        assert_eq!(md_cn[0].command, Some(Command::ExportMarkdown));

        let md_en = ranked_entries("export md", &info, 0);
        assert_eq!(md_en[0].command, Some(Command::ExportMarkdown));

        let stream_cn = ranked_entries("追踪流", &info, 0);
        assert_eq!(stream_cn[0].command, Some(Command::FollowStream));

        let stream_en = ranked_entries("follow stream", &info, 0);
        assert_eq!(stream_en[0].command, Some(Command::FollowStream));
        assert!(!catalog(&info, false, None)
            .iter()
            .any(|entry| entry.command == Command::FilterFlow));

        let raw_en = ranked_entries("raw hex", &info, 0);
        assert_eq!(raw_en[0].command, Some(Command::ToggleRawBytes));

        let diag_cn = ranked_entries("诊断", &info, 0);
        assert_eq!(
            diag_cn[0].command,
            Some(Command::SwitchAnalysis(AnalysisMode::Diagnostics))
        );
    }

    #[test]
    fn non_empty_query_falls_back_to_quick_filter() {
        let preview = |_: usize| None;
        let info = sample_context(100, &preview);

        let ip_entries = ranked_entries("192.168.1.10", &info, 0);
        assert_eq!(
            ip_entries.last().and_then(|e| e.command.as_ref()),
            Some(&Command::QuickFilter("192.168.1.10".to_owned()))
        );

        let port_entries = ranked_entries(":443", &info, 0);
        assert_eq!(
            port_entries[0].command,
            Some(Command::QuickFilter(":443".to_owned()))
        );
    }

    #[test]
    fn ime_confirmation_and_cancellation_keep_palette_open() {
        let ctx = egui::Context::default();
        let info = sample_context(50, &|_| None);
        let mut state = State::default();
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let ime = egui::Event::Ime;
        let run = |state: &mut State, events| {
            let mut command = None;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(960.0, 640.0))),
                    events,
                    ..Default::default()
                },
                |ctx| command = show_with_time_range(ctx, state, &info, true, false),
            );
            command
        };
        state.open_fresh();
        assert_eq!(run(&mut state, vec![]), None);
        assert_eq!(
            run(
                &mut state,
                vec![
                    ime(egui::ImeEvent::Enabled),
                    ime(egui::ImeEvent::Preedit("zhui".into()))
                ]
            ),
            None
        );
        assert_eq!(run(&mut state, vec![key(Key::ArrowDown)]), None);
        assert_eq!(state.selected, 0);
        assert_eq!(
            run(
                &mut state,
                vec![
                    key(Key::Escape),
                    ime(egui::ImeEvent::Preedit(String::new())),
                    ime(egui::ImeEvent::Disabled)
                ]
            ),
            None
        );
        assert!(state.open);
        assert_eq!(
            run(
                &mut state,
                vec![
                    ime(egui::ImeEvent::Enabled),
                    ime(egui::ImeEvent::Preedit("zhui".into()))
                ]
            ),
            None
        );
        assert_eq!(
            run(
                &mut state,
                vec![
                    key(Key::Enter),
                    ime(egui::ImeEvent::Commit("追踪流".into()))
                ]
            ),
            None
        );
        assert!(state.open);
        assert_eq!(state.query, "追踪流");
        assert_eq!(
            run(&mut state, vec![key(Key::Enter)]),
            Some(Command::FollowStream)
        );
        assert!(!state.open);
    }

    #[test]
    fn tab_focused_row_owns_enter_and_closing_restores_workspace_focus() {
        let ctx = egui::Context::default();
        let info = sample_context(20, &|_| None);
        let mut state = State::default();
        let outside = egui::Id::new("outside-palette");
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let run = |state: &mut State, events| {
            let mut command = None;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(960.0, 640.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let rect = ui.available_rect_before_wrap();
                        ui.interact(rect, outside, Sense::click());
                    });
                    command = show_with_time_range(ctx, state, &info, true, false);
                },
            );
            command
        };
        ctx.memory_mut(|m| m.request_focus(outside));
        state.open_fresh();
        run(&mut state, vec![]);
        // The first Area pass measures an invisible card. Traverse the visible widgets.
        run(&mut state, vec![]);
        let palette_id = egui::Id::new("command-palette");
        let search_id = palette_id.with("search");
        assert_eq!(ctx.memory(|m| m.focused()), Some(search_id));
        let row_id = |index: usize| palette_id.with(("result", index));
        let last = ranked_entries_for_scope(crate::i18n::Language::ZhCn, "", &info, 0, true, None)
            .len()
            - 1;
        let reverse_tab = egui::Event::Key {
            key: Key::Tab,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::SHIFT,
        };
        run(&mut state, vec![reverse_tab.clone()]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(row_id(last)));
        run(&mut state, vec![key(Key::Tab)]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(search_id));
        run(&mut state, vec![key(Key::Tab)]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(row_id(0)));
        run(&mut state, vec![reverse_tab]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(search_id));
        let release_tab = egui::Event::Key {
            key: Key::Tab,
            physical_key: None,
            pressed: false,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        run(&mut state, vec![key(Key::Tab)]);
        run(&mut state, vec![release_tab]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(row_id(0)));
        run(&mut state, vec![key(Key::ArrowDown)]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(row_id(1)));
        state.selected = 0;
        assert_eq!(
            run(&mut state, vec![key(Key::Enter)]),
            ranked_entries("", &info, 0)[1].command
        );
        assert_eq!(ctx.memory(|m| m.focused()), Some(outside));
        state.open_fresh();
        state.query = "#0".into();
        assert_eq!(run(&mut state, vec![key(Key::Enter)]), None);
        assert!(state.open);
        let invalid = ranked_entries("#0", &info, 0);
        assert_eq!(invalid.len(), 1);
        assert!(invalid[0].subtitle.contains("#1–#20"));
        assert!(invalid[0].command.is_none());
        run(&mut state, vec![key(Key::Tab)]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(search_id));
    }

    #[test]
    fn palette_ui_executes_on_enter_and_closes_on_escape() {
        let ctx = egui::Context::default();
        let preview = |idx: usize| Some(format!("DNS query #{idx}"));
        let info = sample_context(50, &preview);
        let mut state = State::default();
        state.open_fresh();
        state.query = "#10".to_owned();

        let mut command = None;
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(960.0, 640.0))),
                events: vec![egui::Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                command = show_with_time_range(ctx, &mut state, &info, true, false);
            },
        );
        assert_eq!(command, Some(Command::JumpToFrame(9)));
        assert!(!state.open);

        state.open_fresh();
        let mut esc_cmd = None;
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(960.0, 640.0))),
                events: vec![egui::Event::Key {
                    key: Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                esc_cmd = show_with_time_range(ctx, &mut state, &info, true, false);
            },
        );
        assert_eq!(esc_cmd, None);
        assert!(!state.open);
    }
}
