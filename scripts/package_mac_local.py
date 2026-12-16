#!/usr/bin/env python3
"""Bundle a locally or CI-built Pakt macOS .app without installing."""
import argparse
import hashlib
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile

DEFAULT_BUNDLE_ID = "io.github.vvynot.pakt"


def main():
    root = Path(__file__).resolve().parents[1]
    base_info = plistlib.loads((root / "crates/desktop/Info.local.plist").read_bytes())
    default_version = str(base_info.get("CFBundleShortVersionString", "0.21.16"))
    default_build = int(base_info.get("CFBundleVersion", "136"))

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build", type=int, default=default_build)
    parser.add_argument("--version", default=default_version)
    parser.add_argument(
        "--bundle-id",
        default=DEFAULT_BUNDLE_ID,
        help=f"CFBundleIdentifier for the .app bundle (default: {DEFAULT_BUNDLE_ID})",
    )
    parser.add_argument(
        "--allow-replace",
        action="store_true",
        help="Replace an existing .app bundle directory at --output",
    )
    parser.add_argument(
        "--no-sign",
        action="store_true",
        help="Skip ad-hoc codesign and verification (useful when signing separately)",
    )
    args = parser.parse_args()

    dst = args.output.expanduser().absolute()
    if dst.suffix != ".app" or dst.is_symlink() or args.build < 1:
        parser.error("choose a .app path (not a symlink) and a positive build number")
    if dst.exists():
        if not args.allow_replace or not dst.is_dir():
            parser.error("target already exists; choose a new .app path or pass --allow-replace")
    dst.parent.mkdir(parents=True, exist_ok=True)

    info = dict(base_info)
    info.update(
        CFBundleIdentifier=args.bundle_id,
        CFBundleName=dst.stem,
        CFBundleDisplayName=dst.stem,
        CFBundleVersion=str(args.build),
        CFBundleIconFile="ProtocolAnalyzer.icns",
        CFBundleShortVersionString=args.version,
    )

    with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".pakt-stage-") as temp:
        bundle = Path(temp) / dst.name
        contents = bundle / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "Resources").mkdir()
        shutil.copyfile(
            root / "crates/desktop/assets/ProtocolAnalyzer.icns",
            contents / "Resources" / info["CFBundleIconFile"],
        )
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        exe = contents / "MacOS" / info["CFBundleExecutable"]
        shutil.copyfile(args.binary, exe)
        exe.chmod(0o755)
        if not args.no_sign:
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(bundle)], check=True)
            subprocess.run(
                ["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)],
                check=True,
            )
        sha = hashlib.sha256(exe.read_bytes()).hexdigest()
        if dst.is_symlink():
            parser.error("target became a symlink during staging")
        if dst.exists():
            if not args.allow_replace or not dst.is_dir():
                parser.error("target became occupied during staging")
            backup = Path(temp) / f".old-{dst.name}"
            dst.rename(backup)
        bundle.rename(dst)
        print(f"{sha}  {dst}")


if __name__ == "__main__":
    main()
