#!/usr/bin/env python3
"""Build a standalone Windows x64 ZIP for Pakt from a locked Cargo release. Never install anything."""
import argparse
from collections import OrderedDict
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "crates/desktop/assets"
TITLE = "Pakt"
TARGET = "x86_64-pc-windows-gnu"
EXAMPLE_HASH = "659a6798ec5f132f1eeafeaf1d1278374fbdaf06b9c9ad039ac97ca3ec798cac"
FILES = {
    "protocol-analyzer-desktop": TITLE + ".exe",
    "protocol-analyzer-cli": "tools/pakt-cli.exe",
    "protocol-analyzer-agent": "tools/pakt-agent.exe",
}


def parse_windows_version(rc_path: Path = ASSETS / "ProtocolAnalyzer.rc"):
    """Parse FileVersion, ProductVersion, and Build number from ProtocolAnalyzer.rc."""
    text = rc_path.read_text(encoding="utf-8")
    fv = re.search(r'VALUE\s+"FileVersion"\s*,\s*"([^"\\]+)\\0"', text)
    pv = re.search(r'VALUE\s+"ProductVersion"\s*,\s*"([^"\\]+)\\0"', text)
    if not fv or not pv:
        raise ValueError(f"cannot parse FileVersion/ProductVersion from {rc_path}")
    file_version = fv.group(1)
    product_version = pv.group(1)
    bm = re.search(r"Build\s+(\d+)", product_version)
    if bm:
        build_number = bm.group(1)
    else:
        parts = file_version.split(".")
        if len(parts) < 4 or not parts[3].isdigit():
            raise ValueError(
                f"cannot parse build number from ProductVersion {product_version!r} or FileVersion {file_version!r}"
            )
        build_number = parts[3]
    return file_version, product_version, build_number


FILE_VERSION, PRODUCT_VERSION, BUILD_NUMBER = parse_windows_version()

USAGE = f"""Pakt  ·  Windows x64  ·  v{PRODUCT_VERSION} (Build {BUILD_NUMBER})
https://github.com/Vvynot/pakt

========================================================================
Quick Start (English)
========================================================================
1. Extract the entire Pakt folder and double-click Pakt.exe.
   Pakt.exe requests Administrator elevation (UAC) automatically on launch
   so local live packet capture works out of the box. For unprivileged
   offline CLI workflows, use .\\tools\\pakt-cli.exe.
2. Open examples\\Network Lab.pcapng from the top-left File menu, or drag
   and drop it onto Pakt.exe.
   - This synthetic 60s / 14,240-frame demo includes process attribution.
   - Explore the three main views: Topology, Packets, and Connections & Diagnostics.
   - In Topology, click "Video Studio", drag a busy time window, switch to
     Packets to inspect frames, click a frame for Packet Details & byte
     highlighting, and check Connections & Diagnostics for streams/alerts.
3. System Tray & Settings
   - Click the Pakt icon in the notification area (including hidden icons)
     for Quick Monitor. Double-click to open the workbench. Right-click for
     settings, capture controls, or Quit.
   - Switch between rates and packets in the last 60 seconds. Click an app
     or peer to pin it. Click a pinned row to inspect it in the workbench.
     Use the pin at the top to keep the panel open, or Esc to dismiss it.
4. Local Live Capture
   - Pakt.exe launches elevated (UAC) automatically, so live local capture
     works out of the box without restarting as administrator.
   - Choose an interface under Settings -> Capture & Storage (IPv4 socket or
     Windows Packet Monitor when supported), then click Start Capture.
   - Neither capture backend installs drivers or stops other system captures.
5. Remote SSH Capture & CLI Tools
   - Configure remote hosts in Settings -> Remote (uses system OpenSSH).
   - .\\tools\\pakt-cli.exe remains unprivileged for offline CLI workflows.
     CLI example in PowerShell from this folder:
       .\\tools\\pakt-cli.exe analyze .\\examples\\demo_traffic.pcap
   - Remote capture agent binary is bundled at .\\tools\\pakt-agent.exe.

========================================================================
快速开始（中文）
========================================================================
1. 请先解压整个 Pakt 文件夹，再双击运行 Pakt.exe。
   Pakt.exe 启动时会自动请求管理员权限（UAC），以便开箱即用进行本机实时采集；
   .\\tools\\pakt-cli.exe 保持普通用户权限，适用于离线命令行分析流程。
2. 从左上角菜单打开 examples\\Network Lab.pcapng，或直接将其拖到 Pakt.exe 上。
   - 打开后，左上角的文件名就是文档菜单，可切换文件、另存抓包或导出报告。
   - 该演示包含 60 秒、14,240 帧合成流量及应用归属（普通 PCAP 通常不含进程信息）。
   - 主工作台包含「拓扑」「报文」「连接与诊断」三个视图：在「拓扑」中点击
     Video Studio 并拖选高流量区间，切到「报文」查看帧与字段字节高亮，再切到
     「连接与诊断」查看流、异常与统计。
3. 设置与系统托盘
   - 单击任务栏右下角的 Pakt 图标打开快捷监控面板，双击打开工作台。
     如果看不到图标，请先展开隐藏图标。右键菜单里可以打开设置、控制采集或退出。
   - 在最近 60 秒的曲线上切换速率和包数。单击拓扑里的应用或远端即可钉选，
     单击钉选行在工作台查看详情。顶部图钉可保持面板打开，按 Esc 收起。
4. 本机实时采集
   - Pakt.exe 启动时已通过 UAC 自动获取管理员权限，无需手动右键以管理员重启。
   - 在「设置 → 采集与存储」选择网卡（IPv4 方式仅含 IP 层；支持独立 Packet
     Monitor 的系统可选以太网接口），回到「本机」点击「开始采集」。
   - 两种方式均不安装驱动，也不会停止其他程序正在使用的系统抓包会话。
5. 远端采集与命令行
   - 在「设置 → 远端」配置 SSH 主机与 Agent 路径（依赖系统 OpenSSH）。
   - .\\tools\\pakt-cli.exe 保持普通用户权限运行离线命令行工作流，PowerShell 样例：
       .\\tools\\pakt-cli.exe analyze .\\examples\\demo_traffic.pcap

========================================================================
Integrity & Notices / 完整性与声明
========================================================================
- Verify extracted files against SHA256SUMS.txt.
- Third-party open-source notices are listed in THIRD_PARTY.txt.
- Do not share captures containing sensitive traffic or credentials.
- If the display driver lacks OpenGL support, the GUI window may not open,
  while .\\tools\\pakt-cli.exe still works standalone.
"""


def cargo(*args, offline=False):
    cmd = ["cargo", *args, "--locked"]
    if offline:
        cmd.append("--offline")
    return subprocess.check_output(cmd, cwd=ROOT, text=True, encoding="utf-8")


def check_pe(exe, gui=False, file_version=FILE_VERSION):
    data = exe.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"not an executable: {exe}")
    pe = struct.unpack_from("<I", data, 60)[0]
    if data[pe:pe + 6] != b"PE\0\0\x64\x86" or data[pe + 24:pe + 26] != b"\x0b\x02":
        raise ValueError(f"expected a 64-bit Windows x64 PE file: {exe}")
    subsystem = struct.unpack_from("<H", data, pe + 24 + 68)[0]
    if subsystem != (2 if gui else 3):
        raise ValueError(f"incorrect PE subsystem: {exe}")
    if gui:
        if b".rsrc" not in data or file_version.encode("utf-16le") not in data:
            raise ValueError(f"missing Windows icon/version resource ({file_version})")
        if b"PerMonitorV2" not in data:
            raise ValueError("missing embedded PerMonitorV2 Windows manifest")
        if b"requireAdministrator" not in data:
            raise ValueError("missing embedded requireAdministrator Windows manifest")


def notices(target, offline=False):
    """Keep licenses and author's notices with the normal dependency closure."""
    meta = json.loads(
        cargo("metadata", "--format-version", "1", "--filter-platform", target, offline=offline)
    )
    tree = cargo(
        "tree",
        "--workspace",
        "--target",
        target,
        "--edges",
        "normal",
        "--prefix",
        "none",
        "--format",
        "{p}",
        offline=offline,
    )
    used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
    libs = [
        p for p in meta["packages"]
        if p["source"] and (p["name"], "v" + p["version"]) in used
    ]
    libs.sort(key=lambda p: (p["name"], p["version"]))
    if not {"eframe", "epaint_default_fonts", "libsqlite3-sys"} <= {p["name"] for p in libs}:
        raise RuntimeError("incomplete dependency inventory")
    texts = OrderedDict()

    def add(path):
        text = path.read_text("utf-8-sig").strip()
        if not text:
            raise ValueError(f"empty notice at {path.name}")
        return texts.setdefault(text, len(texts) + 1)

    def path_of(name):
        for p in libs:
            if p["name"] == name:
                return Path(p["manifest_path"]).parent
        return None

    apache = add(ASSETS / "droid/LICENSE.txt")
    error_code_dir = path_of("error-code")
    boost = add(error_code_dir / "LICENSE") if error_code_dir is not None else None
    serde_dir = path_of("serde")
    if serde_dir is None:
        raise RuntimeError("serde missing from dependency closure")
    mit = (serde_dir / "LICENSE-MIT").read_text(encoding="utf-8")
    mit = mit[mit.index("Permission is hereby granted"):]
    index = [
        "Third-party notices for Pakt",
        "",
        "Each component below references numbered texts in the appendix.",
        "Rust standard library — https://www.rust-lang.org/policies/licenses",
        "SQLite — https://sqlite.org/copyright.html",
        "",
    ]
    for p in libs:
        directory = Path(p["manifest_path"]).parent
        names = ("licen", "copyright", "copying", "notice")
        paths = [q for q in directory.iterdir() if q.is_file() and q.name.lower().startswith(names)]
        refs = [add(q) for q in sorted(paths)]
        author = ", ".join(p.get("authors", []))
        if not refs:
            if "Apache-2.0" in (p["license"] or ""):
                refs = [apache]
            elif p["license"] == "BSL-1.0" and boost is not None:
                refs = [boost]
            elif p["license"] == "MIT" and author:
                text = f"Copyright (c) {author}\n\n{mit.strip()}"
                refs = [texts.setdefault(text, len(texts) + 1)]
            else:
                raise ValueError(f"missing license: {p['name']}")
        if p["name"] == "epaint_default_fonts":
            refs += [add(q) for q in sorted(directory.rglob("*.txt"))]
        index += [
            f"{p['name']} {p['version']} ({p['license']}) {refs}",
            author,
            p["repository"] or "",
            "",
        ]
    for folder in ["source-serif-4", "droid"]:
        refs = [add(q) for q in sorted((ASSETS / folder).iterdir()) if q.suffix in (".txt", ".md")]
        index.append(f"Bundled font {folder} {refs}")
    for text, key in texts.items():
        index += ["", f"---------- [{key}] ----------", text]
    return "\n".join(index) + "\n"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bundle(args, out):
    stage = out / TITLE
    stage.mkdir()
    for binary, member in FILES.items():
        src = args.bin / (binary + ".exe")
        check_pe(src, gui=binary.endswith("desktop"))
        dst = stage / member
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    samples = stage / "examples"
    samples.mkdir()
    for sample in ("demo_traffic.pcap", "coursework_attribution.pcapng", "protocol_decode_cases.pcapng"):
        shutil.copyfile(ROOT / "fixtures" / sample, samples / sample)
    # The end-user sample uses only documentation ranges and synthetic
    # traffic. Generate from the checked-in recipe, never from a live trace.
    demo = samples / "Network Lab.pcapng"
    subprocess.run(
        [sys.executable, "-B", ROOT / "fixtures/generate_topology_session.py", demo],
        check=True,
    )
    if digest(demo) != EXAMPLE_HASH:
        raise RuntimeError("unexpected synthetic capture, check the fixture generator")
    (stage / "README.txt").write_bytes(USAGE.replace("\n", "\r\n").encode("utf-8-sig"))
    (stage / "THIRD_PARTY.txt").write_text(
        notices(args.target, offline=args.offline), encoding="utf-8"
    )
    files = sorted(q for q in stage.rglob("*") if q.is_file())
    sums = "".join(f"{digest(q)}  {q.relative_to(stage).as_posix()}\n" for q in files)
    (stage / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")
    archive = out / "release.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=8) as z:
        for q in sorted(q for q in stage.rglob("*") if q.is_file()):
            item = zipfile.ZipInfo(q.relative_to(out).as_posix(), (2026, 12, 15, 0, 0, 0))
            item.compress_type = zipfile.ZIP_DEFLATED
            item.external_attr = (0o100755 if q.suffix == ".exe" else 0o100644) << 16
            z.writestr(item, q.read_bytes())
    with zipfile.ZipFile(archive) as z:
        if z.testzip() or len(z.infolist()) != len(files) + 1:
            raise RuntimeError("ZIP verification failed")
    sha = digest(archive)
    if args.allow_replace and args.output.exists() and not args.output.is_symlink():
        args.output.unlink()
    with args.output.open("xb") as destination, archive.open("rb") as src:
        shutil.copyfileobj(src, destination)
    print(f"{sha}  {args.output.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--target", default=TARGET, choices=[TARGET, "x86_64-pc-windows-msvc"])
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to cargo (always uses --locked)",
    )
    parser.add_argument(
        "--allow-replace",
        action="store_true",
        help="Replace an existing regular .zip file at --output",
    )
    args = parser.parse_args()
    if not args.output.name.endswith(".zip") or args.output.is_symlink():
        parser.error("choose a .zip file path (not a symlink)")
    if args.output.exists() and not args.allow_replace:
        parser.error("choose a new .zip file (or pass --allow-replace)")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        bundle(args, Path(tmp))


if __name__ == "__main__":
    main()
