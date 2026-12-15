#!/usr/bin/env python3
"""Verify that all relative Markdown links and image paths resolve to real files."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_ATTR_RE = re.compile(r"""(?:src|srcset|href)=["']([^"']+)["']""")


def collect_markdown_files() -> list[Path]:
    files: list[Path] = []
    for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md"):
        p = ROOT / name
        if p.exists():
            files.append(p)
    for folder in (ROOT / "docs", ROOT / "crates"):
        if folder.exists():
            files.extend(sorted(folder.rglob("*.md")))
    return files


def strip_code_blocks(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.DOTALL)


def is_external(target: str) -> bool:
    return (
        target.startswith(("http://", "https://", "mailto:", "tel:", "#"))
        or target.startswith("data:")
    )


def main() -> int:
    errors: list[str] = []
    checked = 0
    for md_path in collect_markdown_files():
        text = strip_code_blocks(md_path.read_text(encoding="utf-8"))
        targets = MD_LINK_RE.findall(text) + HTML_ATTR_RE.findall(text)
        for raw in targets:
            if is_external(raw):
                continue
            rel = raw.split("#", 1)[0].split("?", 1)[0].strip()
            if not rel:
                continue
            resolved = (md_path.parent / rel).resolve()
            checked += 1
            if not resolved.exists():
                errors.append(
                    f"{md_path.relative_to(ROOT)} -> broken relative target: {raw}"
                )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: verified {checked} relative documentation links across {len(collect_markdown_files())} Markdown files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
