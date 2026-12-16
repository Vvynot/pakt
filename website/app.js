(function () {
  'use strict';

  /* =========================================================================
     1. Bilingual Dictionary (English + Simplified Chinese)
     ========================================================================= */
  var HTML_I18N_KEYS = {
    permMac: true,
    permWin: true,
    permLinux: true,
    instSshDesc: true,
    instSourceDesc: true
  };

  var I18N = {
    en: {
      pageTitle: 'Pakt — Inspect the wire at 120 fps.',
      skipToContent: 'Skip to content',
      navFeatures: 'Features',
      navPlatforms: 'Platforms',
      navArchitecture: 'Architecture',
      navInstall: 'Install',
      navGithub: 'GitHub',
      versionPill: 'v0.21.16 · Open Source · Rust',
      heroTitle: 'Inspect the wire at 120 fps.',
      heroSubtitle: 'Synchronized log timelines, interactive bipartite topology, and bounded-memory SQLite paged history — with zero-driver native packet capture on macOS, Windows, and Linux.',
      heroGithub: 'View on GitHub',
      heroAllPlatforms: 'All platforms & CLI →',
      downloadFor: 'Download for ',
      downloadFallback: 'Download Latest Release',

      wbTabTopology: 'Topology',
      wbTabPackets: 'Packets',
      wbTabDiagnostics: 'Diagnostics',
      wbScaleLog: 'Log',
      wbScaleLinear: 'Linear',
      wbFollowLive: 'Follow Live',
      wbPaused: 'Paused',
      wbHint: 'Click a node to filter · Double-click for packets · Drag timeline to select range',
      wbLocalApps: 'LOCAL APPS',
      wbActiveFlows: 'BIPARTITE FLOWS',
      wbRemoteEndpoints: 'REMOTE ENDPOINTS',
      wbColTime: 'Time',
      wbColProto: 'Proto',
      wbColFlow: 'Source → Destination',
      wbColLen: 'Len',
      wbColSummary: 'Decoded Summary',
      wbInspectorTree: 'PROTOCOL TREE',
      wbInspectorHex: 'HEX & ASCII BYTES',
      wbHoverBytes: 'Hover a field to highlight bytes',
      wbSearchPlaceholder: 'Filter by protocol, IP, port, or L7 summary...',
      wbClearFilters: 'Clear',
      wbTotalWire: 'Total Wire',
      wbFilteredPrefix: 'Filtered',
      wbVsTotal: 'vs Total',
      wbEdgeLive: 'LIVE',
      wbEdgePaused: 'PAUSED',
      wbEdgeBand: 'RANGE',
      wbSourceLive: 'en0 · Live',
      wbSourceFile: 'Network Lab.pcapng',
      wbFramesUnit: 'frames',
      wbChipApp: 'App',
      wbChipEndpoint: 'Endpoint',
      wbChipProto: 'Protocol',
      wbChipWindow: 'Window',
      wbShowingFrames: function (shown, total) {
        return 'Showing ' + shown + ' of ' + total + ' frames';
      },
      wbTooltipTotal: 'Total',
      wbTooltipFiltered: 'Filtered',
      wbTooltipNow: 'Now',
      wbInspectAction: 'Inspect Packets →',

      diagTcpLabel: 'TCP Anomalies',
      diagTcpSub: '4 out-of-order · 3 fast retransmit',
      diagDnsLabel: 'DNS Latency (p95)',
      diagDnsSub: 'Median 11.2 ms · 1 NXDOMAIN',
      diagIcmpLabel: 'ICMP Errors',
      diagIcmpSub: 'Port unreachable (Type 3 Code 3)',
      diagDropLabel: 'Kernel Drops',
      diagDropSub: '0.00% ring loss · PKTAP healthy',
      diagTopFlows: 'CAUSAL FINDINGS & ANOMALOUS FLOWS',
      diagClickInspect: 'Click Inspect to filter packets',

      metricTests: 'Automated Tests',
      metricTestsDesc: 'Unit, property, integration & desktop journey suites',
      metricWarnings: 'Warnings Across 3 OSes',
      metricWarningsDesc: 'Clean builds across macOS, Windows & Linux targets',
      metricFrames: 'Frames in Bounded RAM',
      metricFramesDesc: 'SQLite WAL paged history with O(1) viewport slicing',
      metricDrivers: 'Third-Party Kernel Drivers',
      metricDriversDesc: 'Pure native PKTAP, PktMon & AF_PACKET TPACKET_V3',

      featuresEyebrow: 'ENGINEERED FOR CLARITY',
      featuresTitle: 'Everything a modern packet workbench should feel like.',
      featuresLead: 'Built from scratch in Rust to eliminate freezing tables, multi-gigabyte RAM spikes, and fragile kernel driver installers.',
      bento1Tag: 'TIMELINE',
      bento1Title: 'Synchronized Log Timeline & Multi-Track Comparison',
      bento1Desc: 'See 1-packet DNS queries alongside 100 MB/s QUIC bursts on a smooth logarithmic curve. Brush any time range to lock topology, diagnostics, and packet rows simultaneously, or veil total traffic behind any selected app.',
      bento2Tag: 'TOPOLOGY',
      bento2Title: 'Interactive Bipartite Topology',
      bento2Desc: 'Pivot instantaneously across App, IP, and Port views. Hover to isolate connected threads, click to filter, or double-click to dive straight into decoded frames.',
      bento3Tag: 'STORAGE ENGINE',
      bento3Title: 'Bounded-Memory SQLite Paged History',
      bento3Desc: 'Leave captures running for hours without ballooning memory. Indexed SQLite WAL pages stream only the active viewport slice to the UI while preserving full PCAPNG provenance.',
      bento4Tag: 'NATIVE CAPTURE',
      bento4Title: 'Zero-Driver Capture & Resident Background Mode',
      bento4Desc: 'No Npcap installers, no unsigned kernel extensions. Pakt speaks directly to each OS kernel\'s first-party capture path and stays reachable from your native menu bar or system tray.',
      bento5Tag: 'DISSECTION',
      bento5Title: 'Deep L2–L7 Dissection & Byte Correlation',
      bento5Desc: 'Zero-allocation protocol parsing across Ethernet, VLAN, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, TLS SNI/ALPN, QUIC, HTTP, and SSH — with instant protocol-tree to hex-byte cross-highlighting.',
      bento6Tag: 'HEADLESS & CLI',
      bento6Title: 'Remote SSH Agent & Fast O(1)-RAM CLI',
      bento6Desc: 'Attach your desktop workbench directly to remote Linux servers over SSH stdio with zero open ports, or script automated capture slicing and analysis via the standalone Rust CLI.',

      platformsEyebrow: 'CROSS-PLATFORM NATIVE',
      platformsTitle: 'First-class on macOS, Windows, Linux & remote hosts.',
      platformsLead: 'One cohesive Rust codebase compiled natively for Apple Silicon, x86_64 Windows, and modern Linux distributions.',
      matPlatform: 'Platform',
      matBackend: 'Capture Backend',
      matAttribution: 'Process Attribution',
      matResident: 'Background UI',
      matDriver: '3rd-Party Driver',
      matMacAttr: 'Per-packet PID & process name',
      matMacResident: 'Native Menu Bar popover',
      matWinAttr: 'Socket & flow correlation',
      matWinResident: 'Native Win32 System Tray',
      matLinuxAttr: 'Socket & remote host view',
      matLinuxResident: 'Desktop & SSH Agent daemon',
      matNone: 'None',
      matNoneNoNpcap: 'None (No Npcap)',

      tabSsh: 'Remote SSH Agent',
      tabSource: 'Build from Source',
      instDownloadRelease: 'Download Latest Release →',
      instSshDocs: 'Remote Agent Guide →',
      copyLabel: 'Copy',
      copiedLabel: 'Copied ✓',
      permHeading: 'Capture Permissions:',
      secModelHeading: 'Security Model:',
      dualLicenseHeading: 'Dual Licensed:',
      permReadMore: 'Read permissions guide →',

      instMacTitle: 'macOS (Apple Silicon) Desktop Bundle',
      instMacDesc: 'Download the latest release bundle or build locally with Metal GPU acceleration. Supports native PKTAP live capture with per-app attribution and a macOS Menu Bar monitor.',
      instMacCodeLabel: 'Build & run locally with Metal renderer',
      permMac: 'Live PKTAP / BPF capture requires privileged access to <code>/dev/bpf*</code> (or opening offline <code>.pcap</code> / <code>.pcapng</code> files with zero elevated permissions).',

      instWinTitle: 'Windows x64 Portable Package',
      instWinDesc: 'Zero-dependency portable archive with bundled SQLite and native Win32 System Tray. Uses Windows built-in PktMon L2 capture with automatic SIO_RCVALL fallback — no Npcap or WinPcap required.',
      instWinCodeLabel: 'PowerShell — inspect interfaces or launch desktop',
      permWin: '<code>Pakt.exe</code> requests UAC Administrator elevation on launch so live PktMon L2 and raw socket capture work immediately; <code>.\\tools\\pakt-cli.exe</code> runs unelevated for offline PCAP / PCAPNG inspection.',

      instLinuxTitle: 'Linux Native AF_PACKET TPACKET_V3',
      instLinuxDesc: 'High-throughput kernel ring-buffer capture with hardware/kernel nanosecond timestamps and zero root GUI execution via scoped Linux file capabilities.',
      instLinuxCodeLabel: 'Grant least-privilege capture capabilities & capture',
      permLinux: 'Grant <code>cap_net_raw=ep</code> to the capture binary or agent so the desktop workbench never runs as root.',

      instSshTitle: 'Remote Linux Capture Over SSH Stdio',
      instSshDesc: 'Deploy the lightweight <code>protocol-analyzer-agent</code> binary to a remote Linux host. Pakt tunnels framed telemetry and on-demand SQLite pages over standard SSH — zero open daemon ports or firewall rules.',
      instSshCodeLabel: 'Build & prepare the remote agent binary',
      permSsh: 'Authenticates exclusively via your existing SSH keys and OpenSSH config; the agent speaks JSON-framed RPC on stdin/stdout and binds no network sockets.',

      instSourceTitle: 'Build & Verify the Entire Rust Workspace',
      instSourceDesc: 'Requires Rust 1.80+ stable toolchain. Compiles all 5 crates (<code>core</code>, <code>paged-history</code>, <code>agent</code>, <code>cli</code>, <code>desktop</code>) and runs the full test suite.',
      instSourceCodeLabel: 'Clone, test, and build release binaries',
      permSource: 'Available under both MIT and Apache-2.0 licenses. Zero proprietary blobs or cloud telemetry.',

      archEyebrow: 'ARCHITECTURE BLUEPRINT',
      archTitle: 'Five focused Rust crates. Zero wasted copies.',
      archLead: 'Strict separation between kernel capture, bounded SQLite paging, remote SSH transport, and the 120 fps GPU-accelerated workbench.',
      crateCore: 'Capture backends & L2–L7 parser',
      cratePaged: 'SQLite WAL paged index engine',
      crateDesktop: '120 fps workbench & native tray',
      crateCli: 'Streaming O(1)-RAM analysis CLI',
      crateAgent: 'Headless remote SSH capture agent',

      footerTagline: 'Fast, native packet, timeline & topology workbench in Rust.',
      footerLicense: 'Dual-licensed MIT / Apache-2.0',
      footerRepo: 'GitHub Repo',
      footerReleases: 'Releases',
      footerArch: 'Architecture',
      footerFork: 'Modular Fork Guide',
      footerPerms: 'Capture Permissions',
      footerAgent: 'Remote Agent',
      footerSecurity: 'Security Policy'
    },

    zh: {
      pageTitle: 'Pakt — 以 120 帧的速度，透视每一帧网络流量。',
      skipToContent: '跳转到正文',
      navFeatures: '核心特性',
      navPlatforms: '跨平台支持',
      navArchitecture: '架构设计',
      navInstall: '安装使用',
      navGithub: 'GitHub',
      versionPill: 'v0.21.16 · 开源 · Rust 原生编写',
      heroTitle: '以 120 帧的速度，透视每一帧网络流量。',
      heroSubtitle: '同步对数时间线、交互式二分拓扑图、有界内存 SQLite 分页历史引擎 —— 零第三方内核驱动，原生支持 macOS、Windows 与 Linux 实时抓包分析。',
      heroGithub: '访问 GitHub',
      heroAllPlatforms: '查看全平台与 CLI →',
      downloadFor: '下载 ',
      downloadSuffix: ' 版本',
      downloadFallback: '下载最新版本',

      wbTabTopology: '拓扑视图',
      wbTabPackets: '数据包',
      wbTabDiagnostics: '诊断告警',
      wbScaleLog: '对数',
      wbScaleLinear: '线性',
      wbFollowLive: '跟随实时',
      wbPaused: '已暂停',
      wbHint: '单击节点过滤时间线 · 双击直达数据包 · 拖拽时间线框选区间',
      wbLocalApps: '本地进程 (LOCAL APPS)',
      wbActiveFlows: '实时二分流向',
      wbRemoteEndpoints: '远端端点 (ENDPOINTS)',
      wbColTime: '时间',
      wbColProto: '协议',
      wbColFlow: '源地址 → 目标地址',
      wbColLen: '长度',
      wbColSummary: '应用层解析摘要',
      wbInspectorTree: '协议解析树',
      wbInspectorHex: '十六进制与 ASCII 字节',
      wbHoverBytes: '悬停协议字段以高亮对应字节范围',
      wbSearchPlaceholder: '按协议、IP、端口或 L7 摘要筛选...',
      wbClearFilters: '清除',
      wbTotalWire: '全量流量',
      wbFilteredPrefix: '当前筛选',
      wbVsTotal: '对比总量',
      wbEdgeLive: '实时',
      wbEdgePaused: '已暂停',
      wbEdgeBand: '选区锁定',
      wbSourceLive: 'en0 · 实时抓包',
      wbSourceFile: 'Network Lab.pcapng',
      wbFramesUnit: '帧',
      wbChipApp: '应用',
      wbChipEndpoint: '端点',
      wbChipProto: '协议',
      wbChipWindow: '时间窗',
      wbShowingFrames: function (shown, total) {
        return '显示 ' + shown + ' / ' + total + ' 帧';
      },
      wbTooltipTotal: '总速率',
      wbTooltipFiltered: '筛选速率',
      wbTooltipNow: '当前',
      wbInspectAction: '查看数据包 →',

      diagTcpLabel: 'TCP 传输异常',
      diagTcpSub: '4 次乱序到达 · 3 次快速重传',
      diagDnsLabel: 'DNS 延迟 (p95)',
      diagDnsSub: '中位数 11.2 ms · 1 次 NXDOMAIN',
      diagIcmpLabel: 'ICMP 差错报文',
      diagIcmpSub: '端口不可达 (Type 3 Code 3)',
      diagDropLabel: '内核丢包数',
      diagDropSub: '0.00% 环形缓冲丢包 · PKTAP 正常',
      diagTopFlows: '因果健康诊断与异常流列表',
      diagClickInspect: '点击按钮直接定位对应数据包',

      metricTests: '自动化测试用例',
      metricTestsDesc: '覆盖核心解析、属性测试、集成与桌面交互全链路',
      metricWarnings: '三端编译零警告',
      metricWarningsDesc: 'macOS、Windows、Linux 全目标零 Warning 通过',
      metricFrames: '有界内存索引帧数',
      metricFramesDesc: 'SQLite WAL 分页历史引擎，视口查询 O(1) 内存',
      metricDrivers: '第三方内核驱动依赖',
      metricDriversDesc: '纯原生 PKTAP、PktMon 与 AF_PACKET TPACKET_V3',

      featuresEyebrow: '专为清晰与速度而生',
      featuresTitle: '现代网络分析工作台，本该如此丝滑。',
      featuresLead: '使用 Rust 从底层构建，告别列表卡顿、数 GB 内存暴涨与繁琐的驱动安装向导。',
      bento1Tag: '同步时间线',
      bento1Title: '对数 / 线性同步时间线与多轨对比',
      bento1Desc: '在同一条平滑对数曲线上同时看清单帧 DNS 查询与百兆级 QUIC 突发流量。拖拽框选区间即可联动锁定拓扑、诊断与帧列表；选中任意进程时自动淡化总量背景，突出单进程波形。',
      bento2Tag: '交互拓扑',
      bento2Title: '交互式二分流量拓扑（应用 / IP / 端口）',
      bento2Desc: '即时映射本地进程与远端端点之间的实时流量连线。悬停隔离关联路径，单击生成过滤芯片，双击直达已过滤的数据包详情。',
      bento3Tag: '存储引擎',
      bento3Title: '有界内存 SQLite 分页历史引擎',
      bento3Desc: '长时间连续抓包依然保持稳定低内存占用。SQLite WAL 索引仅向界面流式提供当前视口切片，同时完整保留 PCAPNG 原始归档。',
      bento4Tag: '原生抓包',
      bento4Title: '零驱动原生捕获与常驻菜单栏 / 托盘',
      bento4Desc: '无需安装 Npcap 或未签名内核扩展。直连三大操作系统官方抓包路径，并支持 macOS 原生菜单栏与 Windows 系统托盘常驻监控。',
      bento5Tag: '协议解析',
      bento5Title: '深度 L2–L7 协议解码与字节级联动',
      bento5Desc: '零冗余拷贝解析 Ethernet、VLAN、ARP、IPv4/IPv6、ICMP、TCP、UDP、DNS、TLS SNI/ALPN、QUIC、HTTP 与 SSH，支持协议树与十六进制字节双向高亮。',
      bento6Tag: '远端与命令行',
      bento6Title: 'SSH 远端代理与 O(1) 内存高速 CLI',
      bento6Desc: '桌面端可直接通过标准 SSH stdio 挂载远端 Linux 主机（零监听端口），亦可使用独立 Rust CLI 批处理分析与切片导出。',

      platformsEyebrow: '全平台原生体验',
      platformsTitle: 'macOS、Windows、Linux 与远端主机一等公民支持。',
      platformsLead: '同一套高内聚 Rust 代码库，针对 Apple Silicon、Windows x64 与现代 Linux 发行版原生编译。',
      matPlatform: '操作系统',
      matBackend: '内核捕获后端',
      matAttribution: '进程归因能力',
      matResident: '后台常驻界面',
      matDriver: '第三方驱动',
      matMacAttr: '逐帧 PID 与应用名精准归因',
      matMacResident: '原生 macOS 菜单栏弹窗',
      matWinAttr: '套接字与连接流关联',
      matWinResident: '原生 Win32 系统托盘',
      matLinuxAttr: '主机流视角与远端代理',
      matLinuxResident: '桌面工作台与 SSH Agent',
      matNone: '无需驱动',
      matNoneNoNpcap: '无（无需 Npcap）',

      tabSsh: 'SSH 远端代理',
      tabSource: '从源码编译',
      instDownloadRelease: '下载最新发行版 →',
      instSshDocs: '阅读远端代理文档 →',
      copyLabel: '复制',
      copiedLabel: '已复制 ✓',
      permHeading: '抓包权限说明：',
      secModelHeading: '安全模型：',
      dualLicenseHeading: '双开源协议：',
      permReadMore: '查看完整权限指南 →',

      instMacTitle: 'macOS (Apple Silicon) 桌面安装包',
      instMacDesc: '下载最新发行版应用包，或在本地启用 Metal GPU 渲染构建。原生支持 PKTAP 逐进程实时抓包与菜单栏常驻监控。',
      instMacCodeLabel: '本地启用 Metal 渲染构建并运行',
      permMac: '实时 PKTAP / BPF 捕获需要访问 <code>/dev/bpf*</code> 的特权权限；打开离线 <code>.pcap</code> / <code>.pcapng</code> 文件无需任何提权。',

      instWinTitle: 'Windows x64 便携压缩包',
      instWinDesc: '零外部依赖的便携版，内置 SQLite 与原生 Win32 系统托盘。优先调用系统内置 PktMon L2 抓包并自动兼容 SIO_RCVALL，彻底告别 Npcap。',
      instWinCodeLabel: 'PowerShell — 查看网卡或启动桌面工作台',
      permWin: '<code>Pakt.exe</code> 启动时会请求 UAC 管理员提权以立即支持 PktMon L2 与原始套接字实时抓包；离线 PCAP / PCAPNG 分析可直接使用普通权限运行 <code>.\\tools\\pakt-cli.exe</code>。',

      instLinuxTitle: 'Linux 原生 AF_PACKET TPACKET_V3',
      instLinuxDesc: '基于内核环形缓冲区的高吞吐捕获与纳秒级时间戳，借助文件 Capabilities 权限实现免 root 运行桌面界面。',
      instLinuxCodeLabel: '授予最小化抓包权限并执行捕获',
      permLinux: '为抓包二进制或代理授予 <code>cap_net_raw=ep</code> 即可，无需以 root 身份启动图形界面。',

      instSshTitle: '基于 SSH Stdio 的远端 Linux 捕获',
      instSshDesc: '将轻量级 <code>protocol-analyzer-agent</code> 部署到目标 Linux 服务器。Pakt 通过标准 SSH 通道传输分帧遥测与按需 SQLite 页面，无需开放任何 TCP 端口或防火墙规则。',
      instSshCodeLabel: '编译并准备远端代理二进制',
      permSsh: '完全复用现有 SSH 密钥与 OpenSSH 配置；代理仅在 stdin/stdout 上通信，不监听任何网络套接字。',

      instSourceTitle: '编译并验证完整 Rust 工作空间',
      instSourceDesc: '需要 Rust 1.80+ 稳定版工具链。一键编译全部 5 个 crate（<code>core</code>、<code>paged-history</code>、<code>agent</code>、<code>cli</code>、<code>desktop</code>）并运行全量测试套件。',
      instSourceCodeLabel: '克隆仓库、运行测试并构建发行版',
      permSource: '采用 MIT 与 Apache-2.0 双协议开源。无任何闭源二进制与云端遥测。',

      archEyebrow: '系统架构蓝图',
      archTitle: '五个职责清晰的 Rust Crate，零冗余拷贝。',
      archLead: '在内核捕获、有界 SQLite 分页索引、SSH 远端传输与 120 帧 GPU 桌面渲染之间保持清晰边界。',
      crateCore: '原生抓包后端与 L2–L7 解析器',
      cratePaged: 'SQLite WAL 分页历史索引引擎',
      crateDesktop: '120 fps 桌面工作台与原生托盘',
      crateCli: 'O(1) 内存流式分析命令行工具',
      crateAgent: '无端口 SSH 远端 Linux 抓包代理',

      footerTagline: '使用 Rust 构建的高速原生数据包、时间线与拓扑分析工作台。',
      footerLicense: 'MIT / Apache-2.0 双协议开源',
      footerRepo: 'GitHub 仓库',
      footerReleases: '发行版本',
      footerArch: '架构文档',
      footerFork: '模块化与 Fork 指南',
      footerPerms: '抓包权限指南',
      footerAgent: '远端代理文档',
      footerSecurity: '安全策略'
    }
  };

  /* =========================================================================
     2. Workbench Domain Model (RFC 5737 Documentation IPs + mDNS)
     ========================================================================= */
  var PROTOCOLS = ['ARP', 'ICMP', 'DNS', 'UDP', 'QUIC', 'TCP']; // stack order bottom -> top
  var PROTO_COLORS_LIGHT = {
    TCP: '#2563eb',
    QUIC: '#0891b2',
    UDP: '#9333ea',
    DNS: '#d97706',
    ICMP: '#dc2626',
    ARP: '#059669'
  };
  var PROTO_COLORS_DARK = {
    TCP: '#3b82f6',
    QUIC: '#22d3ee',
    UDP: '#c084fc',
    DNS: '#fbbf24',
    ICMP: '#f87171',
    ARP: '#34d399'
  };

  var APPS = [
    {
      id: 'video-studio',
      name: 'Video Studio',
      sub: 'pid 4821 · Media Engine',
      proto: 'QUIC',
      icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="23 7 16 12 23 17 23 7"></polygon><rect x="1" y="5" width="15" height="14" rx="2"></rect></svg>'
    },
    {
      id: 'browser',
      name: 'Browser',
      sub: 'pid 2194 · Network Service',
      proto: 'TCP',
      icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>'
    },
    {
      id: 'cloud-sync',
      name: 'Cloud Sync',
      sub: 'pid 3310 · Chunk Daemon',
      proto: 'TCP',
      icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"></path></svg>'
    },
    {
      id: 'ssh-agent',
      name: 'SSH Agent',
      sub: 'pid 1802 · Tunnel Mux',
      proto: 'TCP',
      icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line></svg>'
    },
    {
      id: 'mdns',
      name: 'mDNS',
      sub: 'pid 412 · Discovery',
      proto: 'UDP',
      icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"></path><path d="M8.53 16.11a6 6 0 0 1 6.95 0"></path><line x1="12" y1="20" x2="12.01" y2="20"></line></svg>'
    }
  ];

  var ENDPOINTS = [
    { id: 'ep-media', addr: '203.0.113.42:443', ip: '203.0.113.42', port: 443, host: 'media-edge.example.net', proto: 'QUIC' },
    { id: 'ep-api',   addr: '198.51.100.18:443', ip: '198.51.100.18', port: 443, host: 'api.example.net', proto: 'TCP' },
    { id: 'ep-dns',   addr: '198.51.100.53:53', ip: '198.51.100.53', port: 53, host: 'resolver.example.net', proto: 'DNS' },
    { id: 'ep-ssh',   addr: '203.0.113.90:22', ip: '203.0.113.90', port: 22, host: 'bastion.example.net', proto: 'TCP' },
    { id: 'ep-mdns',  addr: '224.0.0.251:5353', ip: '224.0.0.251', port: 5353, host: 'local.mDNS', proto: 'UDP' }
  ];

  var EDGES = [
    { id: 'e0', app: 'video-studio', ep: 'ep-media', proto: 'QUIC', basePps: 185, avgBytes: 1340, burstFreq: 0.14, phase: 0.4 },
    { id: 'e1', app: 'video-studio', ep: 'ep-api',   proto: 'TCP',  basePps: 64,  avgBytes: 1180, burstFreq: 0.21, phase: 1.9 },
    { id: 'e2', app: 'browser',      ep: 'ep-api',   proto: 'QUIC', basePps: 92,  avgBytes: 980,  burstFreq: 0.17, phase: 2.7 },
    { id: 'e3', app: 'browser',      ep: 'ep-media', proto: 'TCP',  basePps: 76,  avgBytes: 1320, burstFreq: 0.12, phase: 3.8 },
    { id: 'e4', app: 'browser',      ep: 'ep-dns',   proto: 'DNS',  basePps: 14,  avgBytes: 96,   burstFreq: 0.35, phase: 0.9 },
    { id: 'e5', app: 'cloud-sync',   ep: 'ep-api',   proto: 'TCP',  basePps: 118, avgBytes: 1410, burstFreq: 0.09, phase: 5.1 },
    { id: 'e6', app: 'cloud-sync',   ep: 'ep-dns',   proto: 'DNS',  basePps: 6,   avgBytes: 88,   burstFreq: 0.29, phase: 4.2 },
    { id: 'e7', app: 'ssh-agent',    ep: 'ep-ssh',   proto: 'TCP',  basePps: 34,  avgBytes: 230,  burstFreq: 0.23, phase: 1.1, secondaryProto: 'ICMP' },
    { id: 'e8', app: 'mdns',         ep: 'ep-mdns',  proto: 'UDP',  basePps: 22,  avgBytes: 174,  burstFreq: 0.19, phase: 2.3, secondaryProto: 'ARP' }
  ];

  var APP_MAP = {};
  APPS.forEach(function (a) { APP_MAP[a.id] = a; });
  var EP_MAP = {};
  ENDPOINTS.forEach(function (e) { EP_MAP[e.id] = e; });

  /* =========================================================================
     3. Global & Workbench State
     ========================================================================= */
  var prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var HISTORY_LEN = 128;
  var SAMPLE_SECS = 0.25;

  var state = {
    lang: document.documentElement.dataset.lang === 'zh' ? 'zh' : 'en',
    theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
    os: detectOS(),

    sourceMode: 'live', // 'live' | 'file'
    tab: 'topology',    // 'topology' | 'packets' | 'diagnostics'
    metric: 'pps',      // 'pps' | 'bps'
    scale: 'log',       // 'log' | 'linear'
    scaleBlend: 1,      // 1 = log, 0 = linear
    veilBlend: 0,       // 0 = unfiltered, 1 = active filter veil
    followLive: !prefersReducedMotion,

    filterApp: null,
    filterEp: null,
    filterProto: null,
    timeBand: null,     // { start: 0..1, end: 0..1 }

    hoverNode: null,    // { kind: 'app'|'ep', id }
    hoverEdge: null,    // edge id
    hoverCanvasX: null, // normalized 0..1
    dragStartNorm: null,
    dragCurrentNorm: null,

    packetSearch: '',
    selectedPacketId: null,
    hlRange: null,      // [start, end)
    hlFieldKey: null,

    tick: 0,
    subPhase: 0,
    totalFrames: 48912,
    history: [],
    packets: [],
    nextFrameNum: 1001,

    diagTcpCount: 7,
    diagDnsP95: 38.4,
    diagIcmpCount: 1
  };

  /* =========================================================================
     4. Utility & Deterministic Wire Packet Synthesizer
     ========================================================================= */
  function detectOS() {
    var ua = (navigator.userAgent || '').toLowerCase();
    var plat = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '').toLowerCase();
    if (plat.indexOf('mac') !== -1 || ua.indexOf('mac os') !== -1) return 'macos';
    if (plat.indexOf('win') !== -1 || ua.indexOf('windows') !== -1) return 'windows';
    if (plat.indexOf('linux') !== -1 || ua.indexOf('linux') !== -1) return 'linux';
    return 'macos';
  }

  function protoColors() {
    return state.theme === 'dark' ? PROTO_COLORS_DARK : PROTO_COLORS_LIGHT;
  }

  function t(key) {
    var dict = I18N[state.lang] || I18N.en;
    return dict[key] !== undefined ? dict[key] : (I18N.en[key] || key);
  }

  function formatRate(val, metric) {
    if (!isFinite(val) || val < 0) val = 0;
    if (metric === 'bps') {
      if (val >= 1000000) return (val / 1000000).toFixed(2) + ' MB/s';
      if (val >= 1000) return (val / 1000).toFixed(1) + ' KB/s';
      return Math.round(val) + ' B/s';
    }
    if (val >= 1000) return (val / 1000).toFixed(1) + 'k pkt/s';
    if (val >= 10) return Math.round(val) + ' pkt/s';
    return val.toFixed(1) + ' pkt/s';
  }

  function formatCompactRate(val, metric) {
    if (!isFinite(val) || val < 0) val = 0;
    if (metric === 'bps') {
      if (val >= 1000000) return (val / 1000000).toFixed(1) + 'M';
      if (val >= 1000) return (val / 1000).toFixed(0) + 'K';
      return Math.round(val) + 'B';
    }
    if (val >= 1000) return (val / 1000).toFixed(1) + 'k';
    return String(Math.round(val));
  }

  function formatInt(n) {
    return Math.round(n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  function ipToBytes(ip) {
    return ip.split('.').map(function (n) { return parseInt(n, 10) & 255; });
  }

  function pushU16(arr, v) {
    arr.push((v >> 8) & 255, v & 255);
  }

  function pushU32(arr, v) {
    arr.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
  }

  function pushAscii(arr, str) {
    for (var i = 0; i < str.length; i++) {
      arr.push(str.charCodeAt(i) & 127);
    }
  }

  function pushDnsName(arr, host) {
    var parts = host.split('.');
    for (var i = 0; i < parts.length; i++) {
      arr.push(parts[i].length & 63);
      pushAscii(arr, parts[i]);
    }
    arr.push(0);
  }

  function buildPacketRecord(frameNum, relTimeSec, spec) {
    var srcIp = spec.srcIp || '192.0.2.15';
    var dstIp = spec.dstIp;
    var srcPort = spec.srcPort || 52410;
    var dstPort = spec.dstPort;
    var proto = spec.proto;
    var bytes = [];
    var layers = [];

    // 1. Ethernet II Header (14 bytes: 0..14)
    var dstMac = proto === 'ARP' ? [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] : [0x02, 0x42, 0xc0, 0x00, 0x02, 0x01];
    var srcMac = [0x02, 0x42, 0xc0, 0x00, 0x02, 0x0f];
    var etherType = proto === 'ARP' ? 0x0806 : 0x0800;
    for (var i = 0; i < 6; i++) bytes.push(dstMac[i]);
    for (var j = 0; j < 6; j++) bytes.push(srcMac[j]);
    pushU16(bytes, etherType);

    layers.push({
      id: 'eth',
      label: 'Ethernet II',
      summary: '02:42:c0:00:02:0f → ' + (proto === 'ARP' ? 'ff:ff:ff:ff:ff:ff' : '02:42:c0:00:02:01'),
      range: [0, 14],
      fields: [
        { id: 'eth.dst', label: 'Destination MAC', val: proto === 'ARP' ? 'ff:ff:ff:ff:ff:ff' : '02:42:c0:00:02:01', range: [0, 6] },
        { id: 'eth.src', label: 'Source MAC', val: '02:42:c0:00:02:0f', range: [6, 12] },
        { id: 'eth.type', label: 'EtherType', val: proto === 'ARP' ? '0x0806 (ARP)' : '0x0800 (IPv4)', range: [12, 14] }
      ]
    });

    if (proto === 'ARP') {
      // ARP payload (28 bytes: 14..42)
      pushU16(bytes, 0x0001); // Ethernet
      pushU16(bytes, 0x0800); // IPv4
      bytes.push(6, 4);
      pushU16(bytes, 0x0001); // Request
      for (var k = 0; k < 6; k++) bytes.push(srcMac[k]);
      ipToBytes('192.0.2.15').forEach(function (b) { bytes.push(b); });
      bytes.push(0, 0, 0, 0, 0, 0);
      ipToBytes('192.0.2.1').forEach(function (b) { bytes.push(b); });

      layers.push({
        id: 'arp',
        label: 'ARP (Address Resolution)',
        summary: 'Who has 192.0.2.1? Tell 192.0.2.15',
        range: [14, 42],
        fields: [
          { id: 'arp.op', label: 'Opcode', val: '1 (Request)', range: [20, 22] },
          { id: 'arp.sip', label: 'Sender IP', val: '192.0.2.15', range: [28, 32] },
          { id: 'arp.tip', label: 'Target IP', val: '192.0.2.1', range: [38, 42] }
        ]
      });
    } else {
      // IPv4 Header (20 bytes: 14..34)
      var ipProtoNum = proto === 'TCP' ? 6 : (proto === 'ICMP' ? 1 : 17);
      var l4Payload = [];
      var l4Layer = null;
      var l7Layer = null;

      if (proto === 'TCP') {
        var seq = (0x1a420000 + frameNum * 1380) >>> 0;
        var ack = (0x08b10000 + frameNum * 256) >>> 0;
        var flags = spec.anomaly ? 0x18 : 0x18;
        pushU16(l4Payload, srcPort);
        pushU16(l4Payload, dstPort);
        pushU32(l4Payload, seq);
        pushU32(l4Payload, ack);
        l4Payload.push(0x50, flags); // header len 20, PSH+ACK
        pushU16(l4Payload, 65535);
        pushU16(l4Payload, 0x4e2a ^ (frameNum & 0xff));
        pushU16(l4Payload, 0x0000);

        var l7Start = 54;
        if (spec.l7Kind === 'SSH') {
          pushU32(l4Payload, 192);
          l4Payload.push(10);
          pushAscii(l4Payload, 'SSH-2.0-OpenSSH_9.6');
          for (var s = 0; s < 14; s++) l4Payload.push((0xa4 + s * 17 + frameNum) & 255);
          l7Layer = {
            id: 'l7',
            label: 'SSHv2 Protocol',
            summary: spec.summary,
            range: [l7Start, 34 + l4Payload.length],
            fields: [
              { id: 'ssh.len', label: 'Packet Length', val: '192 bytes', range: [l7Start, l7Start + 4] },
              { id: 'ssh.ident', label: 'Banner / Stream', val: 'SSH-2.0-OpenSSH_9.6', range: [l7Start + 5, l7Start + 24] }
            ]
          };
        } else {
          // TLS 1.3 Application Data Record
          l4Payload.push(0x17, 0x03, 0x03);
          pushU16(l4Payload, spec.wireLen - 59 > 0 ? spec.wireLen - 59 : 1240);
          pushAscii(l4Payload, 'tls13:' + (spec.host || 'edge'));
          for (var tIdx = 0; tIdx < 18; tIdx++) l4Payload.push((0x3c + tIdx * 29 + frameNum * 7) & 255);
          l7Layer = {
            id: 'l7',
            label: 'TLS 1.3 Record Layer',
            summary: spec.summary,
            range: [l7Start, 34 + l4Payload.length],
            fields: [
              { id: 'tls.type', label: 'Content Type', val: '0x17 (Application Data)', range: [l7Start, l7Start + 1] },
              { id: 'tls.ver', label: 'Legacy Version', val: '0x0303 (TLS 1.2 / 1.3)', range: [l7Start + 1, l7Start + 3] },
              { id: 'tls.len', label: 'Record Length', val: String(spec.wireLen - 59 > 0 ? spec.wireLen - 59 : 1240) + ' B', range: [l7Start + 3, l7Start + 5] },
              { id: 'tls.enc', label: 'Encrypted Payload', val: 'AEAD-AES-256-GCM', range: [l7Start + 5, 34 + l4Payload.length] }
            ]
          };
        }

        l4Layer = {
          id: 'tcp',
          label: 'TCP',
          summary: srcPort + ' → ' + dstPort + (spec.anomaly ? ' [Fast Retransmit]' : ' [PSH, ACK]'),
          range: [34, 54],
          fields: [
            { id: 'tcp.sport', label: 'Source Port', val: String(srcPort), range: [34, 36] },
            { id: 'tcp.dport', label: 'Destination Port', val: String(dstPort), range: [36, 38] },
            { id: 'tcp.seq', label: 'Sequence Number', val: String(seq), range: [38, 42] },
            { id: 'tcp.flags', label: 'Flags', val: spec.anomaly ? '0x18 (PSH, ACK · Retransmit)' : '0x18 (PSH, ACK)', range: [46, 48] },
            { id: 'tcp.win', label: 'Window Size', val: '65535', range: [48, 50] }
          ]
        };
      } else if (proto === 'ICMP') {
        l4Payload.push(spec.anomaly ? 3 : 0, spec.anomaly ? 3 : 0); // Type, Code
        pushU16(l4Payload, 0x7b31);
        pushU16(l4Payload, 0x04a1);
        pushU16(l4Payload, frameNum & 0xff);
        pushAscii(l4Payload, 'pakt-icmp-probe-01');
        l4Layer = {
          id: 'icmp',
          label: 'ICMPv4',
          summary: spec.summary,
          range: [34, 34 + l4Payload.length],
          fields: [
            { id: 'icmp.type', label: 'Type / Code', val: spec.anomaly ? 'Type 3 Code 3 (Port Unreachable)' : 'Type 0 Code 0 (Echo Reply)', range: [34, 36] },
            { id: 'icmp.id', label: 'Identifier / Seq', val: '0x04a1 / seq=' + (frameNum & 0xff), range: [38, 42] },
            { id: 'icmp.data', label: 'Probe Payload', val: 'pakt-icmp-probe-01', range: [42, 34 + l4Payload.length] }
          ]
        };
      } else {
        // UDP-based: QUIC, DNS, UDP/mDNS
        var udpBody = [];
        if (proto === 'DNS') {
          pushU16(udpBody, (0x8c00 + frameNum) & 0xffff); // TxID
          pushU16(udpBody, spec.isResponse ? 0x8180 : 0x0100); // Flags
          pushU16(udpBody, 1); // QDCOUNT
          pushU16(udpBody, spec.isResponse ? 1 : 0); // ANCOUNT
          pushU16(udpBody, 0);
          pushU16(udpBody, 0);
          var qnameStart = 42 + udpBody.length;
          pushDnsName(udpBody, spec.qname || 'api.example.net');
          var qnameEnd = 42 + udpBody.length;
          pushU16(udpBody, 1); // QTYPE A
          pushU16(udpBody, 1); // QCLASS IN
          if (spec.isResponse) {
            udpBody.push(0xc0, 0x0c);
            pushU16(udpBody, 1);
            pushU16(udpBody, 1);
            pushU32(udpBody, 60);
            pushU16(udpBody, 4);
            ipToBytes('198.51.100.18').forEach(function (b) { udpBody.push(b); });
          }
          l7Layer = {
            id: 'dns',
            label: 'DNS (Domain Name System)',
            summary: spec.summary,
            range: [42, 42 + udpBody.length],
            fields: [
              { id: 'dns.txid', label: 'Transaction ID', val: '0x' + ((0x8c00 + frameNum) & 0xffff).toString(16), range: [42, 44] },
              { id: 'dns.flags', label: 'Flags', val: spec.isResponse ? '0x8180 (Standard response)' : '0x0100 (Standard query)', range: [44, 46] },
              { id: 'dns.qname', label: 'Query Name', val: spec.qname || 'api.example.net', range: [qnameStart, qnameEnd] }
            ]
          };
        } else if (proto === 'QUIC') {
          udpBody.push(0x43); // Short Header 1-RTT
          // 8-byte Destination Connection ID
          for (var d = 0; d < 8; d++) udpBody.push((0x91 + d * 13 + frameNum) & 255);
          // 2-byte Packet Number
          pushU16(udpBody, (frameNum * 3) & 0xffff);
          pushAscii(udpBody, 'QUIC-1RTT');
          for (var q = 0; q < 19; q++) udpBody.push((0x52 + q * 19 + frameNum * 5) & 255);
          l7Layer = {
            id: 'quic',
            label: 'QUIC (RFC 9000 · 1-RTT)',
            summary: spec.summary,
            range: [42, 42 + udpBody.length],
            fields: [
              { id: 'quic.hdr', label: 'Header Form', val: '0x43 (Short Header · Spin=0)', range: [42, 43] },
              { id: 'quic.dcid', label: 'Dest Connection ID', val: '8 bytes', range: [43, 51] },
              { id: 'quic.pn', label: 'Packet Number', val: String((frameNum * 3) & 0xffff), range: [51, 53] },
              { id: 'quic.payload', label: 'Protected Payload', val: 'AEAD ChaCha20-Poly1305', range: [53, 42 + udpBody.length] }
            ]
          };
        } else {
          // mDNS over UDP
          pushU16(udpBody, 0x0000);
          pushU16(udpBody, 0x0000);
          pushU16(udpBody, 1);
          pushU16(udpBody, 0);
          pushU16(udpBody, 0);
          pushU16(udpBody, 0);
          var mdnsStart = 42 + udpBody.length;
          pushDnsName(udpBody, '_services._dns-sd._udp.local');
          var mdnsEnd = 42 + udpBody.length;
          pushU16(udpBody, 12); // PTR
          pushU16(udpBody, 1);
          l7Layer = {
            id: 'mdns',
            label: 'mDNS Multicast Discovery',
            summary: spec.summary,
            range: [42, 42 + udpBody.length],
            fields: [
              { id: 'mdns.hdr', label: 'mDNS Header', val: 'Standard PTR Query', range: [42, 54] },
              { id: 'mdns.qname', label: 'Service Record', val: '_services._dns-sd._udp.local', range: [mdnsStart, mdnsEnd] }
            ]
          };
        }

        pushU16(l4Payload, srcPort);
        pushU16(l4Payload, dstPort);
        pushU16(l4Payload, 8 + udpBody.length);
        pushU16(l4Payload, 0x91c4 ^ (frameNum & 0xff));
        udpBody.forEach(function (b) { l4Payload.push(b); });

        l4Layer = {
          id: 'udp',
          label: 'UDP',
          summary: srcPort + ' → ' + dstPort + ' · Len=' + udpBody.length,
          range: [34, 42],
          fields: [
            { id: 'udp.sport', label: 'Source Port', val: String(srcPort), range: [34, 36] },
            { id: 'udp.dport', label: 'Destination Port', val: String(dstPort), range: [36, 38] },
            { id: 'udp.len', label: 'Length', val: String(8 + udpBody.length) + ' B', range: [38, 40] },
            { id: 'udp.sum', label: 'Checksum', val: '0x' + ((0x91c4 ^ (frameNum & 0xff)) >>> 0).toString(16), range: [40, 42] }
          ]
        };
      }

      // Assemble IPv4 Header
      var ipTotalLen = 20 + l4Payload.length;
      bytes.push(0x45, 0x00);
      pushU16(bytes, ipTotalLen);
      pushU16(bytes, (0x3100 + frameNum) & 0xffff);
      pushU16(bytes, 0x4000); // DF
      bytes.push(64, ipProtoNum);
      pushU16(bytes, 0xb218 ^ (frameNum & 0xff));
      ipToBytes(srcIp).forEach(function (b) { bytes.push(b); });
      ipToBytes(dstIp).forEach(function (b) { bytes.push(b); });
      l4Payload.forEach(function (b) { bytes.push(b); });

      layers.push({
        id: 'ipv4',
        label: 'IPv4',
        summary: srcIp + ' → ' + dstIp + ' · TTL=64',
        range: [14, 34],
        fields: [
          { id: 'ip.ver', label: 'Version / IHL', val: '4 / 20 bytes', range: [14, 15] },
          { id: 'ip.len', label: 'Total Length', val: String(spec.wireLen || ipTotalLen) + ' B', range: [16, 18] },
          { id: 'ip.proto', label: 'Protocol', val: ipProtoNum === 6 ? '6 (TCP)' : (ipProtoNum === 1 ? '1 (ICMP)' : '17 (UDP)'), range: [23, 24] },
          { id: 'ip.src', label: 'Source IP', val: srcIp, range: [26, 30] },
          { id: 'ip.dst', label: 'Destination IP', val: dstIp, range: [30, 34] }
        ]
      });

      if (l4Layer) layers.push(l4Layer);
      if (l7Layer) layers.push(l7Layer);
    }

    return {
      id: frameNum,
      timeSec: relTimeSec,
      appId: spec.appId,
      epId: spec.epId,
      proto: proto,
      src: proto === 'ARP' ? '192.0.2.15' : (proto === 'ICMP' ? srcIp : srcIp + ':' + srcPort),
      dst: proto === 'ARP' ? '192.0.2.1' : (proto === 'ICMP' ? dstIp : dstIp + ':' + dstPort),
      wireLen: spec.wireLen || bytes.length,
      summary: spec.summary,
      anomaly: !!spec.anomaly,
      bytes: bytes,
      layers: layers
    };
  }

  /* =========================================================================
     5. Traffic Simulation Engine
     ========================================================================= */
  function generateSample(stepIdx, isFilePreset) {
    var tVal = stepIdx * SAMPLE_SECS;
    var edgeRates = {};
    var protoPps = { TCP: 0, QUIC: 0, UDP: 0, DNS: 0, ICMP: 0, ARP: 0 };
    var protoBps = { TCP: 0, QUIC: 0, UDP: 0, DNS: 0, ICMP: 0, ARP: 0 };

    // Natural multi-harmonic burst envelope
    var globalWave = 0.82 + 0.25 * Math.sin(tVal * 0.42) + 0.14 * Math.cos(tVal * 1.15);
    var spikeWindow = isFilePreset ? Math.exp(-Math.pow((stepIdx - 76) / 7, 2)) * 1.65 : (Math.sin(tVal * 0.27) > 0.86 ? 0.65 : 0);

    for (var i = 0; i < EDGES.length; i++) {
      var e = EDGES[i];
      var wave = 0.65 + 0.35 * Math.sin(tVal * e.burstFreq * 6 + e.phase) + 0.18 * Math.cos(tVal * 1.7 + e.phase * 2.1);
      var burst = (e.id === 'e0' || e.id === 'e1') ? spikeWindow : (e.id === 'e4' && ((stepIdx + 3) % 13 === 0) ? 1.9 : 0);
      var jitter = 0.92 + 0.16 * Math.abs(Math.sin(stepIdx * 12.9898 + i * 78.233));
      var pps = Math.max(0.4, e.basePps * globalWave * Math.max(0.22, wave + burst) * jitter);
      var bps = pps * e.avgBytes;

      edgeRates[e.id] = { pps: pps, bps: bps };
      protoPps[e.proto] += pps;
      protoBps[e.proto] += bps;

      // Occasional ICMP echo / ARP neighbor traffic
      if (e.secondaryProto === 'ICMP') {
        var icmpPps = ((stepIdx + 2) % 7 === 0) ? 4.2 : 0.6;
        edgeRates[e.id].icmpPps = icmpPps;
        protoPps.ICMP += icmpPps;
        protoBps.ICMP += icmpPps * 84;
      }
      if (e.secondaryProto === 'ARP') {
        var arpPps = ((stepIdx + 5) % 11 === 0) ? 2.4 : 0.3;
        edgeRates[e.id].arpPps = arpPps;
        protoPps.ARP += arpPps;
        protoBps.ARP += arpPps * 42;
      }
    }

    return {
      step: stepIdx,
      edgeRates: edgeRates,
      protoPps: protoPps,
      protoBps: protoBps
    };
  }

  function makeSyntheticPacket(frameNum, relTimeSec, seed) {
    var templates = [
      { appId: 'video-studio', epId: 'ep-media', proto: 'QUIC', dstIp: '203.0.113.42', dstPort: 443, srcPort: 54108, wireLen: 1350, host: 'media-edge', summary: 'QUIC 1-RTT · Protected Payload · 1,350 B' },
      { appId: 'video-studio', epId: 'ep-api',   proto: 'TCP',  dstIp: '198.51.100.18', dstPort: 443, srcPort: 54112, wireLen: 1240, host: 'api', summary: 'TLS 1.3 Application Data · 1,240 B' },
      { appId: 'browser',      epId: 'ep-api',   proto: 'QUIC', dstIp: '198.51.100.18', dstPort: 443, srcPort: 58320, wireLen: 1088, host: 'api', summary: 'QUIC 1-RTT · HTTP/3 DATA Stream #12' },
      { appId: 'browser',      epId: 'ep-media', proto: 'TCP',  dstIp: '203.0.113.42', dstPort: 443, srcPort: 58324, wireLen: 1412, host: 'media-edge', summary: 'TLS 1.3 Application Data · 1,412 B' },
      { appId: 'browser',      epId: 'ep-dns',   proto: 'DNS',  dstIp: '198.51.100.53', dstPort: 53,  srcPort: 59102, wireLen: 79,   qname: 'api.example.net', isResponse: false, summary: 'DNS Standard query A api.example.net' },
      { appId: 'browser',      epId: 'ep-dns',   proto: 'DNS',  dstIp: '198.51.100.53', dstPort: 53,  srcPort: 59102, wireLen: 95,   qname: 'api.example.net', isResponse: true,  summary: 'DNS Response A 198.51.100.18 · 11.4 ms' },
      { appId: 'cloud-sync',   epId: 'ep-api',   proto: 'TCP',  dstIp: '198.51.100.18', dstPort: 443, srcPort: 55901, wireLen: 1448, host: 'sync', summary: 'TLS 1.3 Application Data · Chunk #418' },
      { appId: 'cloud-sync',   epId: 'ep-dns',   proto: 'DNS',  dstIp: '198.51.100.53', dstPort: 53,  srcPort: 55904, wireLen: 84,   qname: 'sync.example.net', isResponse: true, summary: 'DNS Response A 198.51.100.18 · 38.4 ms' },
      { appId: 'ssh-agent',    epId: 'ep-ssh',   proto: 'TCP',  dstIp: '203.0.113.90',  dstPort: 22,  srcPort: 51204, wireLen: 246,  l7Kind: 'SSH', summary: 'SSHv2 Encrypted packet (len=192)' },
      { appId: 'mdns',         epId: 'ep-mdns',  proto: 'UDP',  dstIp: '224.0.0.251',   dstPort: 5353, srcPort: 5353, wireLen: 118,  summary: 'mDNS PTR _services._dns-sd._udp.local' },
      { appId: 'video-studio', epId: 'ep-api',   proto: 'TCP',  dstIp: '198.51.100.18', dstPort: 443, srcPort: 54112, wireLen: 1240, anomaly: true, host: 'api', summary: 'TCP [Fast Retransmit] Out-of-Order Seq=48210' },
      { appId: 'ssh-agent',    epId: 'ep-ssh',   proto: 'ICMP', dstIp: '203.0.113.90',  dstPort: 0,   srcPort: 0,    wireLen: 84,   anomaly: (seed % 23 === 0), summary: (seed % 23 === 0) ? 'ICMPv4 Destination unreachable (Port unreachable)' : 'ICMPv4 Echo reply id=0x04a1 seq=' + (frameNum & 0xff) + ' · 8.2 ms' },
      { appId: 'mdns',         epId: 'ep-mdns',  proto: 'ARP',  dstIp: '192.0.2.1',     dstPort: 0,   srcPort: 0,    wireLen: 42,   summary: 'ARP Who has 192.0.2.1? Tell 192.0.2.15' }
    ];

    var idx = seed % templates.length;
    return buildPacketRecord(frameNum, relTimeSec, templates[idx]);
  }

  function seedHistoryAndPackets(isFilePreset) {
    state.history = [];
    state.tick = isFilePreset ? 0 : 120;
    for (var i = 0; i < HISTORY_LEN; i++) {
      state.history.push(generateSample(state.tick + i, isFilePreset));
    }
    state.tick += HISTORY_LEN;
    state.totalFrames = isFilePreset ? 124860 : 48912;

    state.packets = [];
    state.nextFrameNum = isFilePreset ? 84201 : 1001;
    var spanSec = (HISTORY_LEN - 1) * SAMPLE_SECS;
    for (var p = 0; p < 96; p++) {
      var rel = -spanSec + (p / 95) * spanSec;
      state.packets.push(makeSyntheticPacket(state.nextFrameNum++, rel, p * 7 + (isFilePreset ? 3 : 0)));
    }
    state.selectedPacketId = state.packets[state.packets.length - 1].id;
    state.hlRange = null;
    state.hlFieldKey = null;
  }

  function hasActiveFilter() {
    return !!(state.filterApp || state.filterEp || state.filterProto);
  }

  function edgeMatchesFilter(edge) {
    if (state.filterApp && edge.app !== state.filterApp) return false;
    if (state.filterEp && edge.ep !== state.filterEp) return false;
    if (state.filterProto && edge.proto !== state.filterProto && edge.secondaryProto !== state.filterProto) return false;
    return true;
  }

  function sampleFilteredBreakdown(sample, metric) {
    var out = { TCP: 0, QUIC: 0, UDP: 0, DNS: 0, ICMP: 0, ARP: 0 };
    var useBps = metric === 'bps';
    for (var i = 0; i < EDGES.length; i++) {
      var e = EDGES[i];
      if (!edgeMatchesFilter(e)) continue;
      var er = sample.edgeRates[e.id];
      if (!er) continue;
      if (!state.filterProto || state.filterProto === e.proto) {
        out[e.proto] += useBps ? er.bps : er.pps;
      }
      if (e.secondaryProto === 'ICMP' && er.icmpPps && (!state.filterProto || state.filterProto === 'ICMP')) {
        out.ICMP += useBps ? er.icmpPps * 84 : er.icmpPps;
      }
      if (e.secondaryProto === 'ARP' && er.arpPps && (!state.filterProto || state.filterProto === 'ARP')) {
        out.ARP += useBps ? er.arpPps * 42 : er.arpPps;
      }
    }
    return out;
  }

  function sampleTotalBreakdown(sample, metric) {
    return metric === 'bps' ? sample.protoBps : sample.protoPps;
  }

  function sumProtoMap(map) {
    return map.TCP + map.QUIC + map.UDP + map.DNS + map.ICMP + map.ARP;
  }

  /* =========================================================================
     6. Synchronized HiDPI Waveform Timeline Renderer (<canvas>)
     ========================================================================= */
  var canvas = document.getElementById('wb-timeline-canvas');
  var canvasWrap = document.getElementById('wb-timeline-wrap');
  var ctx = canvas ? canvas.getContext('2d') : null;
  var tooltipEl = document.getElementById('wb-timeline-tooltip');
  var canvasCssW = 800;
  var canvasCssH = 192;

  function resizeTimelineCanvas() {
    if (!canvas || !canvasWrap) return;
    var rect = canvasWrap.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2.5);
    canvasCssW = rect.width;
    canvasCssH = rect.height;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function mapY(val, maxVal, padTop, plotH, logBlend) {
    var clamped = Math.max(0, val);
    var linNorm = maxVal > 0 ? Math.min(1, clamped / maxVal) : 0;
    var logNorm = maxVal > 0 ? Math.min(1, Math.log10(1 + clamped) / Math.log10(1 + maxVal)) : 0;
    var norm = linNorm * (1 - logBlend) + logNorm * logBlend;
    return padTop + plotH * (1 - norm);
  }

  function drawSmoothStacked(pointsX, cumSeriesList, padTop, plotH, maxVal, logBlend, colors, alphaFill, alphaStroke, desaturated) {
    var baseY = padTop + plotH;
    var n = pointsX.length;
    if (n < 2) return;

    for (var p = PROTOCOLS.length - 1; p >= 0; p--) {
      var proto = PROTOCOLS[p];
      var topVals = cumSeriesList[p];
      var botVals = p > 0 ? cumSeriesList[p - 1] : null;
      var color = desaturated ? (state.theme === 'dark' ? '#64748b' : '#94a3b8') : colors[proto];

      ctx.beginPath();
      for (var i = 0; i < n; i++) {
        var x = pointsX[i];
        var y = mapY(topVals[i], maxVal, padTop, plotH, logBlend);
        if (i === 0) {
          ctx.moveTo(x, y);
        } else {
          var prevX = pointsX[i - 1];
          var prevY = mapY(topVals[i - 1], maxVal, padTop, plotH, logBlend);
          var cx = (prevX + x) * 0.5;
          ctx.bezierCurveTo(cx, prevY, cx, y, x, y);
        }
      }

      // Close down to previous cumulative curve (or baseline)
      if (botVals) {
        for (var j = n - 1; j >= 0; j--) {
          var bx = pointsX[j];
          var by = mapY(botVals[j], maxVal, padTop, plotH, logBlend);
          if (j === n - 1) {
            ctx.lineTo(bx, by);
          } else {
            var nextX = pointsX[j + 1];
            var nextY = mapY(botVals[j + 1], maxVal, padTop, plotH, logBlend);
            var bcx = (nextX + bx) * 0.5;
            ctx.bezierCurveTo(bcx, nextY, bcx, by, bx, by);
          }
        }
      } else {
        ctx.lineTo(pointsX[n - 1], baseY);
        ctx.lineTo(pointsX[0], baseY);
      }
      ctx.closePath();

      ctx.save();
      ctx.globalAlpha = alphaFill;
      ctx.fillStyle = color;
      ctx.fill();
      ctx.restore();

      // Crisp top stroke
      ctx.beginPath();
      for (var s = 0; s < n; s++) {
        var sx = pointsX[s];
        var sy = mapY(topVals[s], maxVal, padTop, plotH, logBlend);
        if (s === 0) {
          ctx.moveTo(sx, sy);
        } else {
          var psx = pointsX[s - 1];
          var psy = mapY(topVals[s - 1], maxVal, padTop, plotH, logBlend);
          var scx = (psx + sx) * 0.5;
          ctx.bezierCurveTo(scx, psy, scx, sy, sx, sy);
        }
      }
      ctx.save();
      ctx.globalAlpha = alphaStroke;
      ctx.strokeStyle = color;
      ctx.lineWidth = desaturated ? 1.2 : (p === PROTOCOLS.length - 1 ? 1.9 : 1.35);
      ctx.stroke();
      ctx.restore();
    }
  }

  function renderTimeline() {
    if (!ctx || state.history.length < 2) return;
    var w = canvasCssW;
    var h = canvasCssH;
    var isDark = state.theme === 'dark';
    var colors = protoColors();

    ctx.clearRect(0, 0, w, h);

    var padLeft = 52;
    var padRight = 16;
    var padTop = 32;
    var padBottom = 24;
    var plotW = Math.max(40, w - padLeft - padRight);
    var plotH = Math.max(40, h - padTop - padBottom);

    var hist = state.history;
    var n = hist.length;
    var metric = state.metric;

    // Build cumulative series for total (and filtered if active)
    var totalCum = PROTOCOLS.map(function () { return new Array(n); });
    var filtCum = PROTOCOLS.map(function () { return new Array(n); });
    var maxTotal = metric === 'bps' ? 200000 : 200;

    for (var i = 0; i < n; i++) {
      var tot = sampleTotalBreakdown(hist[i], metric);
      var running = 0;
      for (var p = 0; p < PROTOCOLS.length; p++) {
        running += tot[PROTOCOLS[p]];
        totalCum[p][i] = running;
      }
      if (running > maxTotal) maxTotal = running;
    }

    var filterActive = hasActiveFilter();
    if (filterActive || state.veilBlend > 0.01) {
      for (var fi = 0; fi < n; fi++) {
        var fm = filterActive ? sampleFilteredBreakdown(hist[fi], metric) : sampleTotalBreakdown(hist[fi], metric);
        var fRun = 0;
        for (var fp = 0; fp < PROTOCOLS.length; fp++) {
          fRun += fm[PROTOCOLS[fp]];
          filtCum[fp][fi] = fRun;
        }
      }
    }

    // Nice headroom
    var maxVal = maxTotal * 1.18;

    // Subtle horizontal gridlines + Y-axis labels
    var gridColor = isDark ? 'rgba(255,255,255,0.065)' : 'rgba(15,23,42,0.065)';
    var labelColor = isDark ? '#768399' : '#667085';
    var yTicks = state.scale === 'log'
      ? (metric === 'bps' ? [1000, 10000, 100000, 1000000] : [1, 10, 100, 1000])
      : [maxVal * 0.25, maxVal * 0.5, maxVal * 0.75, maxVal];

    ctx.font = '500 10.5px "SF Mono", "JetBrains Mono", ui-monospace, monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';

    for (var ti = 0; ti < yTicks.length; ti++) {
      var tv = yTicks[ti];
      if (tv > maxVal * 1.05) continue;
      var ty = Math.floor(mapY(tv, maxVal, padTop, plotH, state.scaleBlend)) + 0.5;
      if (ty < padTop - 2 || ty > padTop + plotH + 2) continue;

      ctx.beginPath();
      ctx.moveTo(padLeft, ty);
      ctx.lineTo(padLeft + plotW, ty);
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.stroke();

      ctx.fillStyle = labelColor;
      var tickText = metric === 'bps'
        ? (tv >= 1000000 ? (tv / 1000000).toFixed(0) + ' MB/s' : (tv >= 1000 ? Math.round(tv / 1000) + ' KB/s' : Math.round(tv) + ' B'))
        : (tv >= 1000 ? (tv / 1000).toFixed(tv % 1000 === 0 ? 0 : 1) + 'k' : String(Math.round(tv)));
      ctx.fillText(tickText, padLeft - 8, ty);
    }

    // Baseline
    var baseY = Math.floor(padTop + plotH) + 0.5;
    ctx.beginPath();
    ctx.moveTo(padLeft, baseY);
    ctx.lineTo(padLeft + plotW, baseY);
    ctx.strokeStyle = isDark ? 'rgba(255,255,255,0.12)' : 'rgba(15,23,42,0.12)';
    ctx.stroke();

    // Vertical time ticks along bottom
    var totalSpanSec = (n - 1) * SAMPLE_SECS;
    var timeMarkers = [0, 0.333, 0.666, 1];
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    for (var m = 0; m < timeMarkers.length; m++) {
      var frac = timeMarkers[m];
      var mx = Math.floor(padLeft + plotW * frac) + 0.5;
      ctx.beginPath();
      ctx.moveTo(mx, padTop);
      ctx.lineTo(mx, padTop + plotH);
      ctx.strokeStyle = gridColor;
      ctx.stroke();

      var secAgo = Math.round((1 - frac) * totalSpanSec);
      ctx.fillStyle = labelColor;
      var txt = frac === 1 ? t('wbTooltipNow') : '-' + secAgo + 's';
      ctx.textAlign = frac === 1 ? 'right' : (frac === 0 ? 'left' : 'center');
      ctx.fillText(txt, mx, padTop + plotH + 6);
    }

    // Compute smooth X coordinates with sub-sample scroll glide when Live
    var stepPx = plotW / (n - 2);
    var shiftPx = state.followLive ? state.subPhase * stepPx : 0;
    var pointsX = new Array(n);
    for (var xi = 0; xi < n; xi++) {
      pointsX[xi] = padLeft + xi * stepPx - shiftPx;
    }

    // Clip curves to plot area
    ctx.save();
    ctx.beginPath();
    ctx.rect(padLeft, padTop - 4, plotW, plotH + 5);
    ctx.clip();

    // Draw background total curve (veiled & desaturated when a filter is active)
    var veil = state.veilBlend;
    if (veil > 0.02) {
      drawSmoothStacked(pointsX, totalCum, padTop, plotH, maxVal, state.scaleBlend, colors, 0.14 * (1 - veil * 0.45), 0.32, true);
      drawSmoothStacked(pointsX, filtCum, padTop, plotH, maxVal, state.scaleBlend, colors, 0.34 * veil + 0.12, 0.96, false);
    } else {
      drawSmoothStacked(pointsX, totalCum, padTop, plotH, maxVal, state.scaleBlend, colors, isDark ? 0.28 : 0.22, 0.92, false);
    }

    // Draw active drag or committed Time Band selection
    var activeBand = null;
    if (state.dragStartNorm !== null && state.dragCurrentNorm !== null) {
      activeBand = {
        start: Math.min(state.dragStartNorm, state.dragCurrentNorm),
        end: Math.max(state.dragStartNorm, state.dragCurrentNorm)
      };
    } else if (state.timeBand) {
      activeBand = state.timeBand;
    }

    if (activeBand && (activeBand.end - activeBand.start) > 0.01) {
      var bx1 = padLeft + activeBand.start * plotW;
      var bx2 = padLeft + activeBand.end * plotW;
      ctx.fillStyle = isDark ? 'rgba(59, 130, 246, 0.16)' : 'rgba(0, 102, 230, 0.11)';
      ctx.fillRect(bx1, padTop, bx2 - bx1, plotH);

      ctx.strokeStyle = isDark ? 'rgba(96, 165, 250, 0.85)' : 'rgba(0, 102, 230, 0.72)';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(bx1, padTop);
      ctx.lineTo(bx1, padTop + plotH);
      ctx.moveTo(bx2, padTop);
      ctx.lineTo(bx2, padTop + plotH);
      ctx.stroke();
    }

    // Live right-edge accent line
    if (state.followLive) {
      var rx = Math.floor(padLeft + plotW) - 0.5;
      ctx.beginPath();
      ctx.moveTo(rx, padTop);
      ctx.lineTo(rx, padTop + plotH);
      ctx.strokeStyle = isDark ? 'rgba(52, 211, 153, 0.55)' : 'rgba(5, 150, 105, 0.45)';
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    // Pointer scrub crosshair
    if (state.hoverCanvasX !== null) {
      var hx = Math.floor(padLeft + state.hoverCanvasX * plotW) + 0.5;
      ctx.beginPath();
      ctx.moveTo(hx, padTop);
      ctx.lineTo(hx, padTop + plotH);
      ctx.strokeStyle = isDark ? 'rgba(241, 245, 249, 0.48)' : 'rgba(17, 22, 31, 0.36)';
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.stroke();
      ctx.setLineDash([]);

      var sIdx = Math.max(0, Math.min(n - 1, Math.round(state.hoverCanvasX * (n - 1))));
      var topSeries = filterActive ? filtCum[PROTOCOLS.length - 1] : totalCum[PROTOCOLS.length - 1];
      var dotY = mapY(topSeries[sIdx], maxVal, padTop, plotH, state.scaleBlend);
      ctx.beginPath();
      ctx.arc(hx, dotY, 4, 0, Math.PI * 2);
      ctx.fillStyle = colors.TCP;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = isDark ? '#11151e' : '#ffffff';
      ctx.stroke();
    }

    ctx.restore();
  }

  function updateTimelineTooltip(normX, clientOffsetX) {
    if (!tooltipEl || normX === null || !state.history.length) {
      if (tooltipEl) tooltipEl.hidden = true;
      return;
    }
    var n = state.history.length;
    var idx = Math.max(0, Math.min(n - 1, Math.round(normX * (n - 1))));
    var sample = state.history[idx];
    var totalSpanSec = (n - 1) * SAMPLE_SECS;
    var secAgo = ((1 - idx / (n - 1)) * totalSpanSec).toFixed(1);
    var totMap = sampleTotalBreakdown(sample, state.metric);
    var totSum = sumProtoMap(totMap);
    var active = hasActiveFilter();
    var showMap = active ? sampleFilteredBreakdown(sample, state.metric) : totMap;
    var showSum = sumProtoMap(showMap);
    var colors = protoColors();

    var rowsHtml = '';
    for (var i = PROTOCOLS.length - 1; i >= 0; i--) {
      var p = PROTOCOLS[i];
      if (showMap[p] < 0.05) continue;
      rowsHtml +=
        '<div class="wb-tt-row">' +
          '<span class="wb-tt-key"><span class="proto-dot" style="background:' + colors[p] + '"></span>' + (p === 'QUIC' ? 'QUIC/TLS' : p) + '</span>' +
          '<span class="mono tabular">' + formatRate(showMap[p], state.metric) + '</span>' +
        '</div>';
    }

    tooltipEl.innerHTML =
      '<div class="wb-tt-head">' +
        '<span class="mono">' + (secAgo === '0.0' ? t('wbTooltipNow') : '-' + secAgo + 's') + '</span>' +
        '<span class="mono tabular">' + formatRate(showSum, state.metric) + '</span>' +
      '</div>' +
      (active
        ? '<div class="wb-tt-row" style="margin-bottom:4px;opacity:0.75"><span>' + t('wbTooltipTotal') + '</span><span class="mono tabular">' + formatRate(totSum, state.metric) + '</span></div>'
        : '') +
      rowsHtml;

    tooltipEl.hidden = false;
    var placeLeft = clientOffsetX > canvasCssW * 0.62;
    var leftPx = placeLeft ? Math.max(12, clientOffsetX - 196) : Math.min(canvasCssW - 194, clientOffsetX + 14);
    tooltipEl.style.left = leftPx + 'px';
  }

  /* =========================================================================
     7. Interactive Bipartite Topology + Animated Inline Mini-Sparklines
     ========================================================================= */
  var appsContainer = document.getElementById('wb-topo-apps');
  var epsContainer = document.getElementById('wb-topo-endpoints');
  var topoSvg = document.getElementById('wb-topo-svg');
  var svgStage = document.getElementById('wb-svg-stage');
  var edgeBadge = document.getElementById('wb-edge-badge');

  function computeNodeRates(sample) {
    var appRates = {};
    var epRates = {};
    APPS.forEach(function (a) { appRates[a.id] = 0; });
    ENDPOINTS.forEach(function (e) { epRates[e.id] = 0; });
    if (!sample) return { appRates: appRates, epRates: epRates };

    var useBps = state.metric === 'bps';
    EDGES.forEach(function (edge) {
      var er = sample.edgeRates[edge.id];
      if (!er) return;
      var val = useBps ? er.bps : er.pps;
      appRates[edge.app] += val;
      epRates[edge.ep] += val;
    });
    return { appRates: appRates, epRates: epRates };
  }

  function buildSparkPath(kind, id) {
    var len = 24;
    var start = Math.max(0, state.history.length - len);
    var vals = [];
    var maxV = 1;
    var useBps = state.metric === 'bps';

    for (var i = start; i < state.history.length; i++) {
      var s = state.history[i];
      var sum = 0;
      for (var j = 0; j < EDGES.length; j++) {
        var e = EDGES[j];
        if ((kind === 'app' && e.app === id) || (kind === 'ep' && e.ep === id)) {
          var er = s.edgeRates[e.id];
          if (er) sum += useBps ? er.bps : er.pps;
        }
      }
      vals.push(sum);
      if (sum > maxV) maxV = sum;
    }

    if (vals.length < 2) return '';
    var pts = [];
    for (var k = 0; k < vals.length; k++) {
      var x = (k / (vals.length - 1)) * 56 + 1;
      var y = 14 - (vals[k] / maxV) * 11;
      pts.push(x.toFixed(1) + ',' + y.toFixed(1));
    }
    return pts.join(' ');
  }

  function buildTopologyCards() {
    if (!appsContainer || !epsContainer) return;

    appsContainer.innerHTML = APPS.map(function (app) {
      return (
        '<button type="button" class="wb-node-card" data-node-kind="app" data-node-id="' + app.id + '">' +
          '<div class="wb-node-left">' +
            '<span class="wb-app-glyph" aria-hidden="true">' + app.icon + '</span>' +
            '<div class="wb-node-meta">' +
              '<div class="wb-node-name"><span class="proto-dot proto-' + app.proto.toLowerCase() + '"></span><span>' + app.name + '</span></div>' +
              '<div class="wb-node-sub mono">' + app.sub + '</div>' +
            '</div>' +
          '</div>' +
          '<div class="wb-node-right">' +
            '<span class="wb-node-rate mono tabular" data-rate-app="' + app.id + '">--</span>' +
            '<svg class="wb-spark" viewBox="0 0 58 16" aria-hidden="true"><polyline fill="none" stroke="var(--proto-' + app.proto.toLowerCase() + ')" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" data-spark-app="' + app.id + '" points="1,12 57,12"/></svg>' +
          '</div>' +
        '</button>'
      );
    }).join('');

    epsContainer.innerHTML = ENDPOINTS.map(function (ep) {
      return (
        '<button type="button" class="wb-node-card" data-node-kind="ep" data-node-id="' + ep.id + '">' +
          '<div class="wb-node-left">' +
            '<div class="wb-node-meta">' +
              '<div class="wb-node-name mono"><span class="proto-dot proto-' + ep.proto.toLowerCase() + '"></span><span>' + ep.addr + '</span></div>' +
              '<div class="wb-node-sub">' + ep.host + '</div>' +
            '</div>' +
          '</div>' +
          '<div class="wb-node-right">' +
            '<span class="wb-node-rate mono tabular" data-rate-ep="' + ep.id + '">--</span>' +
            '<svg class="wb-spark" viewBox="0 0 58 16" aria-hidden="true"><polyline fill="none" stroke="var(--proto-' + ep.proto.toLowerCase() + ')" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" data-spark-ep="' + ep.id + '" points="1,12 57,12"/></svg>' +
          '</div>' +
        '</button>'
      );
    }).join('');

    // Attach click, dblclick, hover listeners cleanly
    var cards = document.querySelectorAll('.wb-node-card');
    for (var i = 0; i < cards.length; i++) {
      (function (card) {
        var kind = card.dataset.nodeKind;
        var id = card.dataset.nodeId;
        var clickTimer = null;

        card.addEventListener('mouseenter', function () {
          state.hoverNode = { kind: kind, id: id };
          state.hoverEdge = null;
          updateTopologyHighlights();
          ensureLoopRunning();
        });

        card.addEventListener('mouseleave', function () {
          state.hoverNode = null;
          updateTopologyHighlights();
          ensureLoopRunning();
        });

        card.addEventListener('click', function () {
          if (clickTimer) {
            clearTimeout(clickTimer);
            clickTimer = null;
            // Double-click: lock filter on this node and jump to Packets tab!
            if (kind === 'app') {
              state.filterApp = id;
              state.filterEp = null;
            } else {
              state.filterEp = id;
              state.filterApp = null;
            }
            applyFilterStateChange();
            switchWorkbenchTab('packets');
            return;
          }
          clickTimer = setTimeout(function () {
            clickTimer = null;
            if (kind === 'app') {
              state.filterApp = (state.filterApp === id) ? null : id;
            } else {
              state.filterEp = (state.filterEp === id) ? null : id;
            }
            applyFilterStateChange();
          }, 210);
        });
      })(cards[i]);
    }
  }

  function isEdgeConnectedToFocus(edge) {
    if (state.hoverEdge) return edge.id === state.hoverEdge;
    if (state.hoverNode) {
      return state.hoverNode.kind === 'app' ? edge.app === state.hoverNode.id : edge.ep === state.hoverNode.id;
    }
    if (hasActiveFilter()) return edgeMatchesFilter(edge);
    return true;
  }

  function renderTopologyEdges() {
    if (!topoSvg || !svgStage || state.tab !== 'topology') return;
    var stageRect = svgStage.getBoundingClientRect();
    if (stageRect.width < 12 || stageRect.height < 12) return;

    var latest = state.history[state.history.length - 1];
    var colors = protoColors();
    var useBps = state.metric === 'bps';

    // Measure exact center Y of every card relative to svgStage
    var appY = {};
    var epY = {};
    APPS.forEach(function (a) {
      var el = appsContainer.querySelector('[data-node-id="' + a.id + '"]');
      if (el) {
        var r = el.getBoundingClientRect();
        appY[a.id] = (r.top + r.height * 0.5) - stageRect.top;
      }
    });
    ENDPOINTS.forEach(function (ep) {
      var el = epsContainer.querySelector('[data-node-id="' + ep.id + '"]');
      if (el) {
        var r = el.getBoundingClientRect();
        epY[ep.id] = (r.top + r.height * 0.5) - stageRect.top;
      }
    });

    var w = stageRect.width;
    var maxRate = 1;
    EDGES.forEach(function (e) {
      var er = latest && latest.edgeRates[e.id];
      var v = er ? (useBps ? er.bps : er.pps) : e.basePps;
      if (v > maxRate) maxRate = v;
    });

    topoSvg.setAttribute('viewBox', '0 0 ' + w.toFixed(1) + ' ' + stageRect.height.toFixed(1));

    var parts = [];
    for (var i = 0; i < EDGES.length; i++) {
      var edge = EDGES[i];
      var y1 = appY[edge.app];
      var y2 = epY[edge.ep];
      if (y1 === undefined || y2 === undefined) continue;

      var er = latest && latest.edgeRates[edge.id];
      var rate = er ? (useBps ? er.bps : er.pps) : edge.basePps;
      var thickness = 1.6 + Math.pow(Math.min(1, rate / maxRate), 0.65) * 4.6;
      var c1x = w * 0.44;
      var c2x = w * 0.56;
      var d = 'M 0 ' + y1.toFixed(1) + ' C ' + c1x.toFixed(1) + ' ' + y1.toFixed(1) + ', ' + c2x.toFixed(1) + ' ' + y2.toFixed(1) + ', ' + w.toFixed(1) + ' ' + y2.toFixed(1);
      var color = colors[edge.proto];

      var focusActive = !!(state.hoverNode || state.hoverEdge || hasActiveFilter());
      var connected = isEdgeConnectedToFocus(edge);
      var opacity = focusActive ? (connected ? 0.92 : 0.12) : 0.54;
      var strokeW = (focusActive && connected) ? thickness + 0.9 : thickness;

      parts.push(
        '<g data-edge-group="' + edge.id + '">' +
          '<path class="wb-edge-path" d="' + d + '" stroke="' + color + '" stroke-width="' + strokeW.toFixed(2) + '" stroke-opacity="' + opacity.toFixed(2) + '"/>' +
          ((state.followLive && !prefersReducedMotion && connected)
            ? '<path class="wb-edge-flow" d="' + d + '" stroke="' + (state.theme === 'dark' ? '#ffffff' : '#ffffff') + '" stroke-width="' + Math.max(1.1, strokeW * 0.34).toFixed(2) + '" stroke-opacity="' + (focusActive ? '0.68' : '0.35') + '"/>'
            : '') +
          '<path class="wb-edge-hit" data-edge-id="' + edge.id + '" d="' + d + '"/>' +
        '</g>'
      );
    }

    topoSvg.innerHTML = parts.join('');

    // Wire edge hover & click
    var hits = topoSvg.querySelectorAll('.wb-edge-hit');
    for (var h = 0; h < hits.length; h++) {
      (function (hit) {
        var edgeId = hit.getAttribute('data-edge-id');
        hit.addEventListener('mouseenter', function () {
          state.hoverEdge = edgeId;
          state.hoverNode = null;
          updateTopologyHighlights();
        });
        hit.addEventListener('mouseleave', function () {
          state.hoverEdge = null;
          updateTopologyHighlights();
        });
        hit.addEventListener('click', function () {
          var ed = EDGES.filter(function (x) { return x.id === edgeId; })[0];
          if (!ed) return;
          if (state.filterApp === ed.app && state.filterEp === ed.ep) {
            state.filterApp = null;
            state.filterEp = null;
          } else {
            state.filterApp = ed.app;
            state.filterEp = ed.ep;
          }
          applyFilterStateChange();
        });
      })(hits[h]);
    }
  }

  function updateTopologyMetricsAndSparklines() {
    var latest = state.history[state.history.length - 1];
    if (!latest) return;
    var rates = computeNodeRates(latest);

    APPS.forEach(function (a) {
      var rateEl = appsContainer && appsContainer.querySelector('[data-rate-app="' + a.id + '"]');
      if (rateEl) rateEl.textContent = formatRate(rates.appRates[a.id], state.metric);
      var sparkEl = appsContainer && appsContainer.querySelector('[data-spark-app="' + a.id + '"]');
      if (sparkEl) sparkEl.setAttribute('points', buildSparkPath('app', a.id));
    });

    ENDPOINTS.forEach(function (ep) {
      var rateEl = epsContainer && epsContainer.querySelector('[data-rate-ep="' + ep.id + '"]');
      if (rateEl) rateEl.textContent = formatRate(rates.epRates[ep.id], state.metric);
      var sparkEl = epsContainer && epsContainer.querySelector('[data-spark-ep="' + ep.id + '"]');
      if (sparkEl) sparkEl.setAttribute('points', buildSparkPath('ep', ep.id));
    });

    // Update protocol key live values
    var pMap = hasActiveFilter() ? sampleFilteredBreakdown(latest, state.metric) : sampleTotalBreakdown(latest, state.metric);
    PROTOCOLS.forEach(function (proto) {
      var el = document.querySelector('[data-proto-val="' + proto + '"]');
      if (el) el.textContent = formatCompactRate(pMap[proto], state.metric);
    });

    // Update frame counter
    var fc = document.getElementById('wb-frame-counter');
    if (fc) fc.textContent = formatInt(state.totalFrames) + ' ' + t('wbFramesUnit');
  }

  function updateTopologyHighlights() {
    var focusActive = !!(state.hoverNode || state.hoverEdge || hasActiveFilter());
    var connectedApps = {};
    var connectedEps = {};

    EDGES.forEach(function (edge) {
      if (isEdgeConnectedToFocus(edge)) {
        connectedApps[edge.app] = true;
        connectedEps[edge.ep] = true;
      }
    });

    var cards = document.querySelectorAll('.wb-node-card');
    for (var i = 0; i < cards.length; i++) {
      var card = cards[i];
      var kind = card.dataset.nodeKind;
      var id = card.dataset.nodeId;
      var isSelected = (kind === 'app' && state.filterApp === id) || (kind === 'ep' && state.filterEp === id);
      var isConnected = kind === 'app' ? !!connectedApps[id] : !!connectedEps[id];

      card.classList.toggle('is-selected', isSelected);
      card.classList.toggle('is-highlighted', focusActive && isConnected && !isSelected);
      card.classList.toggle('is-dimmed', focusActive && !isConnected);
    }

    renderTopologyEdges();
    updateEdgeBadge();
  }

  function updateEdgeBadge() {
    if (!edgeBadge) return;
    var latest = state.history[state.history.length - 1];
    if (!latest || (!state.hoverEdge && !state.hoverNode)) {
      edgeBadge.hidden = true;
      return;
    }

    var colors = protoColors();
    var useBps = state.metric === 'bps';

    if (state.hoverEdge) {
      var edge = EDGES.filter(function (x) { return x.id === state.hoverEdge; })[0];
      if (!edge) { edgeBadge.hidden = true; return; }
      var er = latest.edgeRates[edge.id];
      var rateVal = er ? (useBps ? er.bps : er.pps) : 0;
      edgeBadge.innerHTML =
        '<span class="proto-dot" style="display:inline-block;margin-right:6px;background:' + colors[edge.proto] + '"></span>' +
        '<strong>' + APP_MAP[edge.app].name + '</strong> → <span class="mono">' + EP_MAP[edge.ep].addr + '</span>' +
        ' · <span class="mono tabular">' + formatRate(rateVal, state.metric) + '</span>';
      edgeBadge.hidden = false;
      return;
    }

    if (state.hoverNode) {
      var kind = state.hoverNode.kind;
      var id = state.hoverNode.id;
      var total = 0;
      var flowCount = 0;
      var mainProto = 'TCP';
      EDGES.forEach(function (e) {
        if ((kind === 'app' && e.app === id) || (kind === 'ep' && e.ep === id)) {
          flowCount++;
          mainProto = e.proto;
          var er2 = latest.edgeRates[e.id];
          if (er2) total += useBps ? er2.bps : er2.pps;
        }
      });
      var title = kind === 'app' ? APP_MAP[id].name : EP_MAP[id].addr;
      edgeBadge.innerHTML =
        '<span class="proto-dot" style="display:inline-block;margin-right:6px;background:' + colors[mainProto] + '"></span>' +
        '<strong>' + title + '</strong> · ' + flowCount + ' flows · <span class="mono tabular">' + formatRate(total, state.metric) + '</span>';
      edgeBadge.hidden = false;
    }
  }

  /* =========================================================================
     8. Packets Tab + Byte-Level Hex & Protocol Tree Inspector
     ========================================================================= */
  var packetTbody = document.getElementById('wb-packet-tbody');
  var packetsMeta = document.getElementById('wb-packets-meta');
  var packetsBadge = document.getElementById('wb-packets-badge');
  var treeListEl = document.getElementById('wb-tree-list');
  var hexGridEl = document.getElementById('wb-hex-grid');
  var frameTagEl = document.getElementById('wb-inspector-frame-tag');
  var byteSliceLabelEl = document.getElementById('wb-byte-slice-label');

  function getFilteredPackets() {
    var totalSpanSec = (HISTORY_LEN - 1) * SAMPLE_SECS;
    var minRel = state.timeBand ? -totalSpanSec * (1 - state.timeBand.start) : -9999;
    var maxRel = state.timeBand ? -totalSpanSec * (1 - state.timeBand.end) : 9999;
    var query = state.packetSearch.trim().toLowerCase();

    return state.packets.filter(function (pkt) {
      if (state.filterApp && pkt.appId !== state.filterApp) return false;
      if (state.filterEp && pkt.epId !== state.filterEp) return false;
      if (state.filterProto && pkt.proto !== state.filterProto) return false;
      if (pkt.timeSec < minRel - 0.1 || pkt.timeSec > maxRel + 0.1) return false;
      if (query) {
        var hay = (pkt.proto + ' ' + pkt.src + ' ' + pkt.dst + ' ' + pkt.summary + ' ' + APP_MAP[pkt.appId].name).toLowerCase();
        if (hay.indexOf(query) === -1) return false;
      }
      return true;
    });
  }

  function renderPacketList() {
    var filtered = getFilteredPackets();
    if (packetsBadge) packetsBadge.textContent = String(filtered.length);
    if (packetsMeta) packetsMeta.textContent = t('wbShowingFrames')(filtered.length, state.packets.length);

    if (state.tab !== 'packets' || !packetTbody) return;

    // Ensure a valid selected packet
    var sel = filtered.filter(function (p) { return p.id === state.selectedPacketId; })[0];
    if (!sel && filtered.length > 0) {
      sel = filtered[filtered.length - 1];
      state.selectedPacketId = sel.id;
      state.hlRange = null;
      state.hlFieldKey = null;
    }

    // Show newest first (capped to 48 rows for super-snappy DOM)
    var visible = filtered.slice(-48).reverse();
    if (visible.length === 0) {
      packetTbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--ink-muted)">No frames match the current filter.</td></tr>';
      renderInspector(null);
      return;
    }

    packetTbody.innerHTML = visible.map(function (pkt) {
      var isSel = pkt.id === state.selectedPacketId;
      var tStr = pkt.timeSec >= -0.05 ? '0.00s' : pkt.timeSec.toFixed(2) + 's';
      return (
        '<tr data-pkt-id="' + pkt.id + '" class="' + (isSel ? 'is-selected ' : '') + (pkt.anomaly ? 'is-anomaly' : '') + '">' +
          '<td class="col-num mono tabular">#' + pkt.id + '</td>' +
          '<td class="col-time mono tabular">' + tStr + '</td>' +
          '<td class="col-proto"><span class="proto-pill proto-pill-' + pkt.proto + ' mono">' + pkt.proto + '</span></td>' +
          '<td class="col-flow mono">' + pkt.src + ' → ' + pkt.dst + '</td>' +
          '<td class="col-len mono tabular">' + pkt.wireLen + ' B</td>' +
          '<td class="col-summary">' + escapeHtml(pkt.summary) + '</td>' +
        '</tr>'
      );
    }).join('');

    renderInspector(sel);
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function renderInspector(pkt) {
    if (!treeListEl || !hexGridEl) return;
    if (!pkt) {
      treeListEl.innerHTML = '';
      hexGridEl.innerHTML = '';
      if (frameTagEl) frameTagEl.textContent = '--';
      return;
    }

    if (frameTagEl) frameTagEl.textContent = 'Frame #' + pkt.id + ' · ' + pkt.wireLen + ' B';
    if (byteSliceLabelEl && !state.hlFieldKey) {
      byteSliceLabelEl.textContent = t('wbHoverBytes');
    }

    // Protocol Tree
    treeListEl.innerHTML = pkt.layers.map(function (layer) {
      var fieldsHtml = layer.fields.map(function (f) {
        return (
          '<div class="wb-tree-row wb-tree-row-field" data-range-start="' + f.range[0] + '" data-range-end="' + f.range[1] + '" data-field-key="' + f.id + '" data-field-desc="' + escapeHtml(layer.label + ' · ' + f.label + ' [' + f.range[0] + '..' + f.range[1] + ']') + '">' +
            '<span>' + escapeHtml(f.label) + ': <strong class="mono">' + escapeHtml(f.val) + '</strong></span>' +
            '<span class="wb-tree-range mono">[' + f.range[0] + '..' + f.range[1] + ']</span>' +
          '</div>'
        );
      }).join('');

      return (
        '<div class="wb-tree-layer">' +
          '<div class="wb-tree-row wb-tree-row-layer" data-range-start="' + layer.range[0] + '" data-range-end="' + layer.range[1] + '" data-field-key="' + layer.id + '" data-field-desc="' + escapeHtml(layer.label + ' [' + layer.range[0] + '..' + layer.range[1] + ']') + '">' +
            '<span>▾ ' + escapeHtml(layer.label) + ' <span style="font-weight:400;color:var(--ink-muted)">— ' + escapeHtml(layer.summary) + '</span></span>' +
            '<span class="wb-tree-range mono">[' + layer.range[0] + '..' + layer.range[1] + ']</span>' +
          '</div>' +
          fieldsHtml +
        '</div>'
      );
    }).join('');

    // Hex + ASCII 16 bytes per line
    var lines = [];
    for (var offset = 0; offset < pkt.bytes.length; offset += 16) {
      var offStr = offset.toString(16).padStart(4, '0');
      var hexSpans = [];
      var ascSpans = [];
      for (var c = 0; c < 16; c++) {
        var idx = offset + c;
        if (idx < pkt.bytes.length) {
          var b = pkt.bytes[idx];
          var hex = b.toString(16).padStart(2, '0');
          var ch = (b >= 32 && b <= 126) ? escapeHtml(String.fromCharCode(b)) : '.';
          var gapCls = c === 7 ? ' hex-gap' : '';
          hexSpans.push('<span class="hex-byte' + gapCls + '" data-byte-idx="' + idx + '">' + hex + '</span>');
          ascSpans.push('<span class="hex-ascii-char" data-byte-idx="' + idx + '">' + ch + '</span>');
        } else {
          hexSpans.push('<span class="hex-byte' + (c === 7 ? ' hex-gap' : '') + '" style="opacity:0">00</span>');
        }
      }
      lines.push(
        '<div class="hex-line">' +
          '<span class="hex-offset">' + offStr + '</span>' +
          '<span class="hex-bytes">' + hexSpans.join('') + '</span>' +
          '<span class="hex-ascii">' + ascSpans.join('') + '</span>' +
        '</div>'
      );
    }
    hexGridEl.innerHTML = lines.join('');

    // Default highlight the deepest interesting layer if nothing is hovered yet
    var defaultLayer = pkt.layers[pkt.layers.length - 1];
    if (defaultLayer) {
      applyByteHighlight(defaultLayer.range[0], defaultLayer.range[1], defaultLayer.id, defaultLayer.label + ' [' + defaultLayer.range[0] + '..' + defaultLayer.range[1] + ']');
    }
  }

  function applyByteHighlight(start, end, fieldKey, descText) {
    state.hlRange = [start, end];
    state.hlFieldKey = fieldKey;

    if (byteSliceLabelEl) {
      byteSliceLabelEl.textContent = descText || t('wbHoverBytes');
    }

    if (treeListEl) {
      var rows = treeListEl.querySelectorAll('.wb-tree-row');
      for (var r = 0; r < rows.length; r++) {
        rows[r].classList.toggle('is-active', rows[r].dataset.fieldKey === fieldKey);
      }
    }

    if (hexGridEl) {
      var elems = hexGridEl.querySelectorAll('[data-byte-idx]');
      for (var i = 0; i < elems.length; i++) {
        var idx = parseInt(elems[i].dataset.byteIdx, 10);
        elems[i].classList.toggle('is-hl', idx >= start && idx < end);
      }
    }
  }

  function findFieldForByte(pkt, byteIdx) {
    if (!pkt) return null;
    for (var i = pkt.layers.length - 1; i >= 0; i--) {
      var layer = pkt.layers[i];
      if (byteIdx >= layer.range[0] && byteIdx < layer.range[1]) {
        for (var j = 0; j < layer.fields.length; j++) {
          var f = layer.fields[j];
          if (byteIdx >= f.range[0] && byteIdx < f.range[1]) {
            return {
              range: f.range,
              key: f.id,
              desc: layer.label + ' · ' + f.label + ' [' + f.range[0] + '..' + f.range[1] + ']'
            };
          }
        }
        return {
          range: layer.range,
          key: layer.id,
          desc: layer.label + ' [' + layer.range[0] + '..' + layer.range[1] + ']'
        };
      }
    }
    return null;
  }

  /* =========================================================================
     9. Diagnostics Tab
     ========================================================================= */
  function renderDiagnostics() {
    var listEl = document.getElementById('wb-diag-list');
    if (!listEl) return;

    var tcpVal = document.getElementById('diag-tcp-val');
    var dnsVal = document.getElementById('diag-dns-val');
    var icmpVal = document.getElementById('diag-icmp-val');
    if (tcpVal) tcpVal.textContent = String(state.diagTcpCount);
    if (dnsVal) dnsVal.textContent = state.diagDnsP95.toFixed(1) + ' ms';
    if (icmpVal) icmpVal.textContent = String(state.diagIcmpCount);

    var zh = state.lang === 'zh';
    var findings = [
      {
        sev: 'alert',
        sevLabel: zh ? '高优先级' : 'TCP Burst',
        title: zh ? 'Video Studio → 198.51.100.18:443 · 快速重传与乱序突发' : 'Video Studio → 198.51.100.18:443 · Fast Retransmit & Out-of-Order',
        desc: zh ? '最近 30 秒内检测到 3 次 TCP 快速重传，疑似上行拥塞窗口抖动。' : '3 TCP fast retransmissions within the last 30s window during media control burst.',
        filter: { app: 'video-studio', proto: 'TCP' }
      },
      {
        sev: 'warn',
        sevLabel: zh ? '延迟升高' : 'DNS Tail',
        title: zh ? 'Browser → 198.51.100.53:53 · DNS p95 尾部延迟 38.4 ms' : 'Browser → 198.51.100.53:53 · DNS p95 Tail Latency 38.4 ms',
        desc: zh ? '常规查询中位数 11.2 ms，但 sync.example.net 偶发解析长尾。' : 'Median query time is 11.2 ms; occasional resolver tail latency on A/AAAA lookups.',
        filter: { ep: 'ep-dns', proto: 'DNS' }
      },
      {
        sev: 'warn',
        sevLabel: 'ICMP',
        title: zh ? 'SSH Agent → 203.0.113.90 · 捕获到 1 条 ICMP 端口不可达' : 'SSH Agent → 203.0.113.90 · 1 ICMPv4 Port Unreachable Observed',
        desc: zh ? 'Type 3 Code 3 差错报文已自动关联至 SSH Agent 路径探测流。' : 'Type 3 Code 3 error correlated with background reachability probe.',
        filter: { app: 'ssh-agent', proto: 'ICMP' }
      },
      {
        sev: 'ok',
        sevLabel: zh ? '健康' : 'Healthy',
        title: zh ? 'Cloud Sync → 198.51.100.18:443 · 稳定零丢包 TLS 1.3 上传' : 'Cloud Sync → 198.51.100.18:443 · Sustained Zero-Loss TLS 1.3 Stream',
        desc: zh ? '内核环形缓冲 0 丢包，流吞吐与确认序列平稳无重传。' : '0 kernel ring drops, clean ACK progression across continuous chunk uploads.',
        filter: { app: 'cloud-sync', proto: 'TCP' }
      }
    ];

    listEl.innerHTML = findings.map(function (item, idx) {
      return (
        '<div class="wb-diag-item">' +
          '<div class="wb-diag-left">' +
            '<span class="wb-sev-pill wb-sev-' + item.sev + ' mono">' + item.sevLabel + '</span>' +
            '<div>' +
              '<div class="wb-diag-title">' + item.title + '</div>' +
              '<div class="wb-diag-desc">' + item.desc + '</div>' +
            '</div>' +
          '</div>' +
          '<button type="button" class="wb-diag-btn" data-diag-idx="' + idx + '">' + t('wbInspectAction') + '</button>' +
        '</div>'
      );
    }).join('');

    var btns = listEl.querySelectorAll('.wb-diag-btn');
    for (var i = 0; i < btns.length; i++) {
      (function (btn) {
        btn.addEventListener('click', function () {
          var f = findings[parseInt(btn.dataset.diagIdx, 10)].filter;
          state.filterApp = f.app || null;
          state.filterEp = f.ep || null;
          state.filterProto = f.proto || null;
          applyFilterStateChange();
          switchWorkbenchTab('packets');
        });
      })(btns[i]);
    }
  }

  /* =========================================================================
     10. Filter Chips, Chrome Controls & Synchronized UI Updates
     ========================================================================= */
  function renderFilterChips() {
    var chipsEl = document.getElementById('wb-chips');
    var hintEl = document.getElementById('wb-hint');
    if (!chipsEl || !hintEl) return;

    var chips = [];
    if (state.filterApp) {
      chips.push({ key: 'app', label: t('wbChipApp') + ': ' + APP_MAP[state.filterApp].name });
    }
    if (state.filterEp) {
      chips.push({ key: 'ep', label: t('wbChipEndpoint') + ': ' + EP_MAP[state.filterEp].addr });
    }
    if (state.filterProto) {
      chips.push({ key: 'proto', label: t('wbChipProto') + ': ' + (state.filterProto === 'QUIC' ? 'QUIC/TLS' : state.filterProto) });
    }
    if (state.timeBand) {
      var span = (HISTORY_LEN - 1) * SAMPLE_SECS;
      var sSec = ((1 - state.timeBand.start) * span).toFixed(1);
      var eSec = ((1 - state.timeBand.end) * span).toFixed(1);
      chips.push({ key: 'band', label: t('wbChipWindow') + ': -' + sSec + 's – -' + eSec + 's' });
    }

    hintEl.hidden = chips.length > 0;
    if (chips.length === 0) {
      chipsEl.innerHTML = '';
    } else {
      chipsEl.innerHTML =
        chips.map(function (c) {
          return '<button type="button" class="wb-chip" data-remove-chip="' + c.key + '"><span>' + escapeHtml(c.label) + '</span><span class="wb-chip-x" aria-hidden="true">×</span></button>';
        }).join('') +
        (chips.length > 1 ? '<button type="button" class="wb-chip-clear" data-remove-chip="all">' + t('wbClearFilters') + '</button>' : '');
    }

    // Highlight active protocol key button
    var protoBtns = document.querySelectorAll('.wb-proto-key');
    for (var i = 0; i < protoBtns.length; i++) {
      protoBtns[i].classList.toggle('is-active', protoBtns[i].dataset.proto === state.filterProto);
    }

    updateTimelineBadges();
  }

  function updateTimelineBadges() {
    var capEl = document.getElementById('wb-timeline-caption');
    var pillEl = document.getElementById('wb-edge-pill');
    var pillTxt = document.getElementById('wb-edge-pill-text');
    var liveBtn = document.getElementById('wb-live-toggle');
    var liveLbl = document.getElementById('wb-live-label');
    var srcName = document.getElementById('wb-source-name');
    var srcDot = document.getElementById('wb-source-dot');

    if (capEl) {
      var scaleTxt = state.scale === 'log' ? t('wbScaleLog') : t('wbScaleLinear');
      var metricTxt = state.metric === 'bps' ? 'B/s' : 'pkt/s';
      var subject = t('wbTotalWire');
      if (state.filterApp) subject = t('wbFilteredPrefix') + ': ' + APP_MAP[state.filterApp].name + ' (' + t('wbVsTotal') + ')';
      else if (state.filterEp) subject = t('wbFilteredPrefix') + ': ' + EP_MAP[state.filterEp].addr + ' (' + t('wbVsTotal') + ')';
      else if (state.filterProto) subject = t('wbFilteredPrefix') + ': ' + state.filterProto + ' (' + t('wbVsTotal') + ')';
      capEl.textContent = subject + ' · ' + scaleTxt + ' · ' + metricTxt;
    }

    if (pillEl && pillTxt) {
      pillEl.classList.toggle('is-live', state.followLive && !state.timeBand);
      pillEl.classList.toggle('is-band', !!state.timeBand);
      pillTxt.textContent = state.timeBand ? t('wbEdgeBand') : (state.followLive ? t('wbEdgeLive') : t('wbEdgePaused'));
    }

    if (liveBtn && liveLbl) {
      liveBtn.classList.toggle('is-live', state.followLive);
      liveBtn.setAttribute('aria-pressed', String(state.followLive));
      liveLbl.textContent = state.followLive ? t('wbFollowLive') : t('wbPaused');
    }

    if (srcName && srcDot) {
      srcName.textContent = state.sourceMode === 'live' ? t('wbSourceLive') : t('wbSourceFile');
      srcDot.classList.toggle('is-file', state.sourceMode === 'file');
    }
  }

  function applyFilterStateChange() {
    renderFilterChips();
    updateTopologyHighlights();
    updateTopologyMetricsAndSparklines();
    renderPacketList();
    renderTimeline();
    ensureLoopRunning();
  }

  function switchWorkbenchTab(tabName) {
    state.tab = tabName;
    var tabBtns = document.querySelectorAll('[data-wb-tab]');
    for (var i = 0; i < tabBtns.length; i++) {
      var active = tabBtns[i].dataset.wbTab === tabName;
      tabBtns[i].classList.toggle('is-active', active);
      tabBtns[i].setAttribute('aria-selected', String(active));
    }

    var panels = ['topology', 'packets', 'diagnostics'];
    panels.forEach(function (name) {
      var p = document.getElementById('wb-panel-' + name);
      if (p) {
        p.hidden = name !== tabName;
        p.classList.toggle('is-active', name === tabName);
      }
    });

    if (tabName === 'topology') {
      requestAnimationFrame(function () {
        updateTopologyHighlights();
      });
    } else if (tabName === 'packets') {
      renderPacketList();
    } else if (tabName === 'diagnostics') {
      renderDiagnostics();
    }
    ensureLoopRunning();
  }

  /* =========================================================================
     11. Main 60fps Animation Loop (Respects prefers-reduced-motion)
     ========================================================================= */
  var lastRafTime = 0;
  var rafId = null;

  function needsAnimationFrame() {
    var targetScale = state.scale === 'log' ? 1 : 0;
    var targetVeil = hasActiveFilter() ? 1 : 0;
    var blendPending =
      Math.abs(state.scaleBlend - targetScale) > 0.002 ||
      Math.abs(state.veilBlend - targetVeil) > 0.002;
    return (state.followLive && !prefersReducedMotion) || blendPending;
  }

  function ensureLoopRunning() {
    if (rafId === null && needsAnimationFrame()) {
      lastRafTime = 0;
      rafId = requestAnimationFrame(tickLoop);
    }
  }

  function tickLoop(now) {
    rafId = null;
    if (!lastRafTime) lastRafTime = now;
    var dt = Math.min(0.08, (now - lastRafTime) / 1000);
    lastRafTime = now;

    // Smoothly interpolate Log <-> Linear scale & Filter Veil opacity
    var targetScale = state.scale === 'log' ? 1 : 0;
    var targetVeil = hasActiveFilter() ? 1 : 0;
    var ease = prefersReducedMotion ? 1 : Math.min(1, dt * 11);
    var blendChanged = false;
    var animDirty = false;

    if (Math.abs(state.scaleBlend - targetScale) > 0.002) {
      state.scaleBlend += (targetScale - state.scaleBlend) * ease;
      blendChanged = true;
      if (Math.abs(state.scaleBlend - targetScale) <= 0.002) {
        state.scaleBlend = targetScale;
      } else {
        animDirty = true;
      }
    } else if (state.scaleBlend !== targetScale) {
      state.scaleBlend = targetScale;
      blendChanged = true;
    }

    if (Math.abs(state.veilBlend - targetVeil) > 0.002) {
      state.veilBlend += (targetVeil - state.veilBlend) * ease;
      blendChanged = true;
      if (Math.abs(state.veilBlend - targetVeil) <= 0.002) {
        state.veilBlend = targetVeil;
      } else {
        animDirty = true;
      }
    } else if (state.veilBlend !== targetVeil) {
      state.veilBlend = targetVeil;
      blendChanged = true;
    }

    var liveRunning = state.followLive && !prefersReducedMotion;

    if (liveRunning) {
      state.subPhase += dt / SAMPLE_SECS;
      if (state.subPhase >= 1) {
        state.subPhase -= 1;
        var nextSample = generateSample(state.tick++, state.sourceMode === 'file');
        state.history.shift();
        state.history.push(nextSample);

        var addedFrames = Math.max(8, Math.round(sumProtoMap(nextSample.protoPps) * SAMPLE_SECS));
        state.totalFrames += addedFrames;

        // Shift existing packets slightly back in relative time & append fresh frame
        for (var i = 0; i < state.packets.length; i++) {
          state.packets[i].timeSec -= SAMPLE_SECS;
        }
        var freshPkt = makeSyntheticPacket(state.nextFrameNum++, 0, state.tick * 5);
        state.packets.push(freshPkt);
        if (state.packets.length > 110) {
          state.packets.shift();
        }

        // Subtle realistic jitter on diagnostics
        if (state.tick % 28 === 0) {
          state.diagDnsP95 = 34 + (Math.sin(state.tick * 0.7) * 5.2 + 5.2);
          if (state.tab === 'diagnostics') renderDiagnostics();
        }

        updateTopologyMetricsAndSparklines();
        if (state.tab === 'topology') renderTopologyEdges();
        if (state.tab === 'packets' && !state.timeBand && !state.packetSearch) {
          // Keep selected row stable; only refresh count badge & table softly
          var filtered = getFilteredPackets();
          if (packetsBadge) packetsBadge.textContent = String(filtered.length);
          if (packetsMeta) packetsMeta.textContent = t('wbShowingFrames')(filtered.length, state.packets.length);
        }
      }
      renderTimeline();
    } else if (blendChanged) {
      renderTimeline();
    }

    if (liveRunning || animDirty) {
      rafId = requestAnimationFrame(tickLoop);
    } else {
      lastRafTime = 0;
    }
  }

  /* =========================================================================
     12. Language, Theme, OS Detection, Install Tabs & Copy Buttons
     ========================================================================= */
  function updateHeroDownloadCTA() {
    var labelEl = document.getElementById('hero-download-label');
    if (!labelEl) return;
    var osNames = { macos: 'macOS', windows: 'Windows', linux: 'Linux' };
    var osTitle = osNames[state.os];
    if (!osTitle) {
      labelEl.textContent = t('downloadFallback');
      return;
    }
    labelEl.textContent = state.lang === 'zh'
      ? (t('downloadFor') + osTitle + (I18N.zh.downloadSuffix || ''))
      : (t('downloadFor') + osTitle);
  }

  function applyLanguage(lang) {
    state.lang = lang === 'zh' ? 'zh' : 'en';
    document.documentElement.dataset.lang = state.lang;
    document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
    document.title = t('pageTitle');
    try { localStorage.setItem('pakt-lang', state.lang); } catch (_) {}

    var langBtns = document.querySelectorAll('[data-set-lang]');
    for (var i = 0; i < langBtns.length; i++) {
      langBtns[i].setAttribute('aria-pressed', String(langBtns[i].dataset.setLang === state.lang));
    }

    var els = document.querySelectorAll('[data-i18n]');
    for (var j = 0; j < els.length; j++) {
      var key = els[j].dataset.i18n;
      var val = t(key);
      if (typeof val === 'string') {
        if (HTML_I18N_KEYS[key]) {
          els[j].innerHTML = val;
        } else {
          els[j].textContent = val;
        }
      }
    }

    var searchInput = document.getElementById('wb-packet-search');
    if (searchInput) searchInput.placeholder = t('wbSearchPlaceholder');

    updateHeroDownloadCTA();
    renderFilterChips();
    updateTopologyMetricsAndSparklines();
    renderPacketList();
    renderDiagnostics();
    renderTimeline();
  }

  function applyTheme(theme) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = state.theme;
    try { localStorage.setItem('pakt-theme', state.theme); } catch (_) {}
    renderTimeline();
    renderTopologyEdges();
  }

  function selectInstallTab(osTab) {
    var tabs = document.querySelectorAll('[data-os-tab]');
    var panels = document.querySelectorAll('[data-os-panel]');
    for (var i = 0; i < tabs.length; i++) {
      var active = tabs[i].dataset.osTab === osTab;
      tabs[i].classList.toggle('is-active', active);
      tabs[i].setAttribute('aria-selected', String(active));
    }
    for (var j = 0; j < panels.length; j++) {
      var pActive = panels[j].dataset.osPanel === osTab;
      panels[j].hidden = !pActive;
      panels[j].classList.toggle('is-active', pActive);
    }
  }

  function copyText(text, btn) {
    function showDone() {
      var span = btn.querySelector('span');
      btn.classList.add('is-copied');
      if (span) span.textContent = t('copiedLabel');
      setTimeout(function () {
        btn.classList.remove('is-copied');
        if (span) span.textContent = t('copyLabel');
      }, 1700);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(showDone, fallbackCopy);
    } else {
      fallbackCopy();
    }

    function fallbackCopy() {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } catch (_) {}
      document.body.removeChild(ta);
      showDone();
    }
  }

  /* =========================================================================
     13. Event Wiring & Initialization
     ========================================================================= */
  function bindEvents() {
    // Navbar Language & Theme
    var langBtns = document.querySelectorAll('[data-set-lang]');
    for (var i = 0; i < langBtns.length; i++) {
      langBtns[i].addEventListener('click', function () {
        applyLanguage(this.dataset.setLang);
      });
    }

    var themeBtn = document.getElementById('theme-toggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        applyTheme(state.theme === 'dark' ? 'light' : 'dark');
      });
    }

    // Workbench Tabs
    var wbTabs = document.querySelectorAll('[data-wb-tab]');
    for (var ti = 0; ti < wbTabs.length; ti++) {
      wbTabs[ti].addEventListener('click', function () {
        switchWorkbenchTab(this.dataset.wbTab);
      });
    }

    // Metric & Scale toggles
    var metricBtns = document.querySelectorAll('[data-wb-metric]');
    for (var mi = 0; mi < metricBtns.length; mi++) {
      metricBtns[mi].addEventListener('click', function () {
        state.metric = this.dataset.wbMetric;
        for (var k = 0; k < metricBtns.length; k++) {
          var on = metricBtns[k].dataset.wbMetric === state.metric;
          metricBtns[k].classList.toggle('is-active', on);
          metricBtns[k].setAttribute('aria-pressed', String(on));
        }
        updateTimelineBadges();
        updateTopologyMetricsAndSparklines();
        renderTopologyEdges();
        renderTimeline();
      });
    }

    var scaleBtns = document.querySelectorAll('[data-wb-scale]');
    for (var si = 0; si < scaleBtns.length; si++) {
      scaleBtns[si].addEventListener('click', function () {
        state.scale = this.dataset.wbScale;
        for (var k = 0; k < scaleBtns.length; k++) {
          var on = scaleBtns[k].dataset.wbScale === state.scale;
          scaleBtns[k].classList.toggle('is-active', on);
          scaleBtns[k].setAttribute('aria-pressed', String(on));
        }
        updateTimelineBadges();
        renderTimeline();
        ensureLoopRunning();
      });
    }

    // Follow Live / Pause
    var liveBtn = document.getElementById('wb-live-toggle');
    if (liveBtn) {
      liveBtn.addEventListener('click', function () {
        state.followLive = !state.followLive;
        if (state.followLive) {
          state.timeBand = null;
          renderFilterChips();
          renderPacketList();
        }
        updateTimelineBadges();
        renderTopologyEdges();
        renderTimeline();
        ensureLoopRunning();
      });
    }

    // Capture Source Switcher (en0 · Live <-> Network Lab.pcapng)
    var srcToggle = document.getElementById('wb-source-toggle');
    if (srcToggle) {
      srcToggle.addEventListener('click', function () {
        state.sourceMode = state.sourceMode === 'live' ? 'file' : 'live';
        state.timeBand = null;
        state.followLive = state.sourceMode === 'live' && !prefersReducedMotion;
        seedHistoryAndPackets(state.sourceMode === 'file');
        applyFilterStateChange();
        updateTimelineBadges();
        ensureLoopRunning();
      });
    }

    // Protocol Legend Filter Buttons
    var protoBtns = document.querySelectorAll('.wb-proto-key');
    for (var pi = 0; pi < protoBtns.length; pi++) {
      protoBtns[pi].addEventListener('click', function () {
        var proto = this.dataset.proto;
        state.filterProto = (state.filterProto === proto) ? null : proto;
        applyFilterStateChange();
      });
    }

    // Filter Chips removal (event delegation)
    var chipsEl = document.getElementById('wb-chips');
    if (chipsEl) {
      chipsEl.addEventListener('click', function (ev) {
        var btn = ev.target.closest('[data-remove-chip]');
        if (!btn) return;
        var key = btn.dataset.removeChip;
        if (key === 'all') {
          state.filterApp = null;
          state.filterEp = null;
          state.filterProto = null;
          state.timeBand = null;
        } else if (key === 'app') {
          state.filterApp = null;
        } else if (key === 'ep') {
          state.filterEp = null;
        } else if (key === 'proto') {
          state.filterProto = null;
        } else if (key === 'band') {
          state.timeBand = null;
        }
        applyFilterStateChange();
      });
    }

    // Timeline Pointer Scrub + Drag-to-Select Band
    if (canvasWrap) {
      var getNormX = function (ev) {
        var rect = canvasWrap.getBoundingClientRect();
        var padLeft = 52;
        var padRight = 16;
        var plotW = Math.max(40, rect.width - padLeft - padRight);
        var relX = ev.clientX - rect.left - padLeft;
        return {
          norm: Math.max(0, Math.min(1, relX / plotW)),
          offsetX: ev.clientX - rect.left
        };
      };

      canvasWrap.addEventListener('pointerdown', function (ev) {
        var pos = getNormX(ev);
        state.dragStartNorm = pos.norm;
        state.dragCurrentNorm = pos.norm;
        if (canvasWrap.setPointerCapture) {
          try { canvasWrap.setPointerCapture(ev.pointerId); } catch (_) {}
        }
        renderTimeline();
        ensureLoopRunning();
      });

      canvasWrap.addEventListener('pointermove', function (ev) {
        var pos = getNormX(ev);
        state.hoverCanvasX = pos.norm;
        if (state.dragStartNorm !== null) {
          state.dragCurrentNorm = pos.norm;
        }
        updateTimelineTooltip(pos.norm, pos.offsetX);
        renderTimeline();
        ensureLoopRunning();
      });

      canvasWrap.addEventListener('pointerup', function () {
        if (state.dragStartNorm !== null && state.dragCurrentNorm !== null) {
          var a = Math.min(state.dragStartNorm, state.dragCurrentNorm);
          var b = Math.max(state.dragStartNorm, state.dragCurrentNorm);
          if (b - a > 0.025) {
            state.timeBand = { start: a, end: b };
            state.followLive = false;
            applyFilterStateChange();
          } else if (state.timeBand) {
            state.timeBand = null;
            applyFilterStateChange();
          }
        }
        state.dragStartNorm = null;
        state.dragCurrentNorm = null;
        renderTimeline();
      });

      canvasWrap.addEventListener('pointerleave', function () {
        state.hoverCanvasX = null;
        if (tooltipEl) tooltipEl.hidden = true;
        renderTimeline();
      });

      canvasWrap.addEventListener('dblclick', function () {
        if (state.timeBand) {
          state.timeBand = null;
          applyFilterStateChange();
        }
      });
    }

    // Packet Search & Row Selection
    var searchEl = document.getElementById('wb-packet-search');
    if (searchEl) {
      searchEl.addEventListener('input', function () {
        state.packetSearch = this.value;
        renderPacketList();
      });
    }

    if (packetTbody) {
      packetTbody.addEventListener('click', function (ev) {
        var tr = ev.target.closest('tr[data-pkt-id]');
        if (!tr) return;
        state.selectedPacketId = parseInt(tr.dataset.pktId, 10);
        state.hlRange = null;
        state.hlFieldKey = null;
        renderPacketList();
      });
    }

    // Protocol Tree -> Hex Byte Cross-Highlighting
    if (treeListEl) {
      var handleTreeHover = function (ev) {
        var row = ev.target.closest('.wb-tree-row');
        if (!row) return;
        var s = parseInt(row.dataset.rangeStart, 10);
        var e = parseInt(row.dataset.rangeEnd, 10);
        applyByteHighlight(s, e, row.dataset.fieldKey, row.dataset.fieldDesc);
      };
      treeListEl.addEventListener('mouseover', handleTreeHover);
      treeListEl.addEventListener('click', handleTreeHover);
    }

    // Hex Byte -> Protocol Tree Reverse Highlighting
    if (hexGridEl) {
      hexGridEl.addEventListener('mouseover', function (ev) {
        var cell = ev.target.closest('[data-byte-idx]');
        if (!cell) return;
        var byteIdx = parseInt(cell.dataset.byteIdx, 10);
        var pkt = state.packets.filter(function (p) { return p.id === state.selectedPacketId; })[0];
        var hit = findFieldForByte(pkt, byteIdx);
        if (hit) {
          applyByteHighlight(hit.range[0], hit.range[1], hit.key, hit.desc);
        }
      });
    }

    // Install OS Tabs
    var osTabs = document.querySelectorAll('[data-os-tab]');
    for (var oi = 0; oi < osTabs.length; oi++) {
      osTabs[oi].addEventListener('click', function () {
        selectInstallTab(this.dataset.osTab);
      });
    }

    // Copy buttons
    var copyBtns = document.querySelectorAll('[data-copy-target]');
    for (var ci = 0; ci < copyBtns.length; ci++) {
      copyBtns[ci].addEventListener('click', function () {
        var target = document.getElementById(this.dataset.copyTarget);
        if (target) copyText(target.textContent, this);
      });
    }

    // Responsive ResizeObserver
    if (typeof ResizeObserver !== 'undefined') {
      var ro = new ResizeObserver(function () {
        resizeTimelineCanvas();
        renderTimeline();
        renderTopologyEdges();
      });
      if (canvasWrap) ro.observe(canvasWrap);
      if (svgStage) ro.observe(svgStage);
    } else {
      window.addEventListener('resize', function () {
        resizeTimelineCanvas();
        renderTimeline();
        renderTopologyEdges();
      });
    }
  }

  function init() {
    seedHistoryAndPackets(false);
    buildTopologyCards();
    bindEvents();
    selectInstallTab(state.os);
    resizeTimelineCanvas();
    applyLanguage(state.lang);
    updateTopologyHighlights();
    renderDiagnostics();
    renderTimeline();
    ensureLoopRunning();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
