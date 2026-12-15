#!/usr/bin/env python3
"""Build a standalone Linux x86_64 .tar.gz archive for Pakt from a locked Cargo release."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Optional


ROOT = Path(__file__).resolve().parents[1]
TOP_DIR = "pakt"
EXAMPLE_HASH = "659a6798ec5f132f1eeafeaf1d1278374fbdaf06b9c9ad039ac97ca3ec798cac"
FIXED_MTIME = 1797292800  # 2026-12-15T00:00:00Z
BINARIES = {
    "protocol-analyzer-desktop": "pakt",
    "protocol-analyzer-cli": "tools/pakt-cli",
    "protocol-analyzer-agent": "tools/pakt-agent",
}

DESKTOP_ENTRY = """[Desktop Entry]
Type=Application
Version=1.0
Name=Pakt
GenericName=Packet & Topology Analyzer
Comment=Native Packet & Topology Analysis Workbench
Exec=pakt %F
Icon=pakt
Terminal=false
Categories=Network;Development;Monitor;
MimeType=application/vnd.tcpdump.pcap;application/x-pcapng;
StartupNotify=true
StartupWMClass=Pakt
"""


def default_version() -> str:
    cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    in_meta = False
    for line in cargo_toml.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_meta = stripped in ("[workspace.metadata.pakt]", "[workspace.package]")
            continue
        if in_meta:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    return "0.21.14"


def build_readme(version: str) -> str:
    return f"""Pakt  ·  Linux x86_64  ·  v{version}
https://github.com/Vvynot/pakt

========================================================================
Quick Start (English)
========================================================================
1. Extract this archive and launch the desktop workbench:
     ./pakt
   Offline PCAP/PCAPNG analysis requires no root privileges.
2. Open examples/Network Lab.pcapng from the top-left File menu:
   - Synthetic 60s / 14,240-frame capture with process attribution.
   - Explore Topology, Packets, and Connections & Diagnostics.
3. Optional: install desktop shortcut and icon for the current user:
     mkdir -p ~/.local/bin ~/.local/share/applications ~/.local/share/icons/hicolor/256x256/apps
     cp ./pakt ~/.local/bin/pakt
     cp ./share/icons/hicolor/256x256/apps/pakt.png ~/.local/share/icons/hicolor/256x256/apps/pakt.png
     cp ./share/applications/pakt.desktop ~/.local/share/applications/pakt.desktop
4. CLI & Remote Agent Tools:
     ./tools/pakt-cli analyze ./examples/demo_traffic.pcap
     ./tools/pakt-agent --help
5. Local Live Capture (AF_PACKET):
   - Live capture on Linux requires CAP_NET_RAW (e.g. via systemd unit or
     explicit administrator authorization; see crates/agent/deploy/).

========================================================================
快速开始（中文）
========================================================================
1. 解压压缩包后运行主程序：
     ./pakt
   离线分析抓包文件无需 root 权限。
2. 从左上角菜单打开 examples/Network Lab.pcapng：
   - 含 60 秒、14,240 帧合成流量与应用归属，可完整体验拓扑、报文与诊断视图。
3. 命令行与远端采集代理：
     ./tools/pakt-cli analyze ./examples/demo_traffic.pcap
     ./tools/pakt-agent --help
4. 本机实时采集（AF_PACKET）：
   - Linux 实时网卡采集需要 CAP_NET_RAW 权限（建议仅在获授权接口使用）。

========================================================================
Integrity & Licenses / 完整性与许可
========================================================================
- Verify files with: sha256sum -c SHA256SUMS.txt
- Dual-licensed under MIT (LICENSE-MIT) or Apache-2.0 (LICENSE-APACHE).
"""


def check_elf_x86_64(binary: Path) -> None:
    data = binary.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError(f"not an ELF binary: {binary}")
    if data[4] != 2 or data[5] != 1:
        raise ValueError(f"expected 64-bit little-endian ELF binary: {binary}")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != 62:  # EM_X86_64
        raise ValueError(f"expected x86_64 ELF (e_machine=62), got {machine}: {binary}")


def resolve_icon() -> Path:
    for candidate in (ROOT / "website/assets/pakt-icon.png", ROOT / "docs/pakt-icon.png"):
        if candidate.is_file():
            header = candidate.read_bytes()[:8]
            if header != b"\x89PNG\r\n\x1a\n":
                raise ValueError(f"invalid PNG icon header: {candidate}")
            return candidate
    raise FileNotFoundError("pakt-icon.png not found under website/assets/ or docs/")


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    return digest_bytes(path.read_bytes())


def copy_license(stage: Path, filename: str, fallback_source: Optional[Path] = None) -> None:
    src = ROOT / filename
    if src.is_file():
        shutil.copyfile(src, stage / filename)
        return
    if fallback_source is not None and fallback_source.is_file():
        shutil.copyfile(fallback_source, stage / filename)
        return
    raise FileNotFoundError(f"required license file missing: {src}")


def verify_archive(archive: Path, expected_file_count: int) -> None:
    with tarfile.open(archive, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.isfile()]
        names = {m.name for m in members}
        if len(members) != len(names) or len(members) != expected_file_count:
            raise RuntimeError(
                f"tar.gz member count mismatch: got {len(members)}, expected {expected_file_count}"
            )
        prefix = TOP_DIR + "/"
        if not all(name.startswith(prefix) for name in names):
            raise RuntimeError("tar.gz contains member outside top-level pakt/ directory")

        def read_member(rel: str) -> bytes:
            fh = tf.extractfile(prefix + rel)
            if fh is None:
                raise RuntimeError(f"missing tar.gz member: {prefix + rel}")
            return fh.read()

        pakt_bin = read_member("pakt")
        if pakt_bin[:4] != b"\x7fELF" or pakt_bin[4] != 2 or struct.unpack_from("<H", pakt_bin, 18)[0] != 62:
            raise RuntimeError("archived pakt/pakt failed ELF x86_64 verification")

        sums_text = read_member("SHA256SUMS.txt").decode("utf-8")
        checked = set()
        for row in sums_text.splitlines():
            expected_sha, rel = row.split("  ", 1)
            actual_sha = digest_bytes(read_member(rel))
            if actual_sha != expected_sha:
                raise RuntimeError(f"SHA-256 mismatch in tar.gz for {rel}")
            checked.add(prefix + rel)
        if checked != names - {prefix + "SHA256SUMS.txt"}:
            raise RuntimeError("SHA256SUMS.txt does not cover exact tar.gz file set")
        if digest_bytes(read_member("examples/Network Lab.pcapng")) != EXAMPLE_HASH:
            raise RuntimeError("archived examples/Network Lab.pcapng hash mismatch")


def bundle(args, out: Path) -> None:
    stage = out / TOP_DIR
    stage.mkdir()

    for src_name, rel_dst in BINARIES.items():
        src = args.bin / src_name
        check_elf_x86_64(src)
        dst = stage / rel_dst
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        dst.chmod(0o755)

    icon_dst = stage / "share/icons/hicolor/256x256/apps/pakt.png"
    icon_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(resolve_icon(), icon_dst)

    desktop_dst = stage / "share/applications/pakt.desktop"
    desktop_dst.parent.mkdir(parents=True, exist_ok=True)
    desktop_dst.write_text(DESKTOP_ENTRY, encoding="utf-8")

    samples = stage / "examples"
    samples.mkdir()
    for sample in ("demo_traffic.pcap", "coursework_attribution.pcapng", "protocol_decode_cases.pcapng"):
        shutil.copyfile(ROOT / "fixtures" / sample, samples / sample)
    demo = samples / "Network Lab.pcapng"
    subprocess.run(
        [sys.executable, "-B", ROOT / "fixtures/generate_topology_session.py", demo],
        check=True,
    )
    if digest_file(demo) != EXAMPLE_HASH:
        raise RuntimeError("unexpected synthetic capture, check the fixture generator")

    (stage / "README.txt").write_text(build_readme(args.version), encoding="utf-8")
    copy_license(stage, "LICENSE-MIT")
    copy_license(stage, "LICENSE-APACHE", ROOT / "crates/desktop/assets/droid/LICENSE.txt")

    files = sorted(q for q in stage.rglob("*") if q.is_file())
    sums = "".join(f"{digest_file(q)}  {q.relative_to(stage).as_posix()}\n" for q in files)
    (stage / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")

    all_files = sorted(q for q in stage.rglob("*") if q.is_file())
    exec_rel_paths = set(BINARIES.values())
    archive = out / "release.tar.gz"
    with tarfile.open(archive, "w:gz", compresslevel=9) as tf:
        for q in all_files:
            rel = q.relative_to(stage).as_posix()
            data = q.read_bytes()
            info = tarfile.TarInfo(name=f"{TOP_DIR}/{rel}")
            info.size = len(data)
            info.mtime = FIXED_MTIME
            info.mode = 0o755 if rel in exec_rel_paths else 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))

    verify_archive(archive, expected_file_count=len(all_files))
    sha = digest_file(archive)
    if args.allow_replace and args.output.exists() and not args.output.is_symlink():
        args.output.unlink()
    with args.output.open("xb") as destination, archive.open("rb") as src:
        shutil.copyfileobj(src, destination)
    print(f"{sha}  {args.output.name}")


def main():
    ver = default_version()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path, help="Directory with Linux release binaries")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(f"pakt-{ver}-linux-x86_64.tar.gz"),
        help=f"Output .tar.gz path (default: pakt-{ver}-linux-x86_64.tar.gz)",
    )
    parser.add_argument("--version", default=ver, help=f"Pakt release version (default: {ver})")
    parser.add_argument(
        "--allow-replace",
        action="store_true",
        help="Replace an existing regular .tar.gz file at --output",
    )
    args = parser.parse_args()
    if not args.output.name.endswith(".tar.gz") or args.output.is_symlink():
        parser.error("choose a .tar.gz file path (not a symlink)")
    if args.output.exists() and not args.allow_replace:
        parser.error("choose a new .tar.gz file (or pass --allow-replace)")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        bundle(args, Path(tmp))


if __name__ == "__main__":
    main()
