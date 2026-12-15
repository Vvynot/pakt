#!/usr/bin/env python3
"""Check the portable Pakt Windows ZIP, then independently follow the Network Lab example.
Only accepts the known, generated example. Does not launch, install or extract binaries.
"""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import struct
from zipfile import ZipFile

ROOT = "Pakt/"
EXAMPLE_HASH = "659a6798ec5f132f1eeafeaf1d1278374fbdaf06b9c9ad039ac97ca3ec798cac"
EXPECTED_MEMBERS = {
    ROOT + "Pakt.exe",
    ROOT + "tools/pakt-cli.exe",
    ROOT + "tools/pakt-agent.exe",
    ROOT + "README.txt",
    ROOT + "THIRD_PARTY.txt",
    ROOT + "SHA256SUMS.txt",
    ROOT + "examples/demo_traffic.pcap",
    ROOT + "examples/coursework_attribution.pcapng",
    ROOT + "examples/protocol_decode_cases.pcapng",
    ROOT + "examples/Network Lab.pcapng",
}


def check(ok, what):
    if not ok:
        raise ValueError(what)


def demo(path):
    with ZipFile(path) as z:
        files = z.infolist()
        names = {f.filename for f in files}
        check(len(names) == len(files) == 10, "missing or duplicate ZIP member")
        check(names == EXPECTED_MEMBERS, f"unexpected ZIP members: {sorted(names ^ EXPECTED_MEMBERS)}")
        check(
            all(f.file_size < 80 << 20 and f.filename.startswith(ROOT) for f in files),
            "unexpected ZIP layout",
        )
        manifest = ROOT + "SHA256SUMS.txt"
        hashes = {}
        for row in z.read(manifest).decode("utf-8-sig").splitlines():
            digest, name = row.split("  ", 1)
            check(sha256(z.read(ROOT + name)).hexdigest() == digest, name)
            hashes[name] = digest
        check({ROOT + x for x in hashes} == names - {manifest}, "partial manifest")
        for name in ("Pakt.exe", "tools/pakt-cli.exe", "tools/pakt-agent.exe"):
            image = z.read(ROOT + name)
            pe = struct.unpack_from("<I", image, 60)[0]
            check(image[:2] == b"MZ" and image[pe:pe + 6] == b"PE\0\0\x64\x86", name)
        check(hashes["examples/Network Lab.pcapng"] == EXAMPLE_HASH, "wrong example")
        return z.read(ROOT + "examples/Network Lab.pcapng"), hashes


def options(body, pos):
    while pos + 4 <= len(body):
        key, length = struct.unpack_from("<HH", body, pos)
        if not key:
            return
        pos += 4
        yield key, body[pos:pos + length]
        pos += (length + 3) & ~3


def inspect(data, *, workbench_drag=False):
    # Keep the original reference stable even when the chart's label column
    # moves. The second interval is the visible selection from the 1120 pt
    # workbench gesture, measured relative to the first frame, in microseconds.
    if workbench_drag:
        bounds = (17_123_000, 36_829_000)
        expected = (2844, [7168, 863, 443, 51100], [7167, 100, 51100, 443])
    else:
        bounds = (17_183_000, 36_797_000)
        expected = (2829, [7147, 806, 443, 51101], [7146, 131, 51100, 443])
    processes, chosen = [], []
    pos = frames = app_frames = 0
    start = None
    while pos < len(data):
        kind, size = struct.unpack_from("<II", data, pos)
        check(size >= 12 and size % 4 == 0 and pos + size <= len(data), "bad block")
        check(struct.unpack_from("<I", data, pos + size - 4)[0] == size, "block footer")
        body = data[pos + 8:pos + size - 4]
        pos += size
        if kind == 0x80000001:
            processes.append(dict(options(body, 4))[2].decode("ascii"))
        if kind != 6:
            continue
        frames += 1
        _, hi, lo, n, _ = struct.unpack_from("<5I", body)
        stamp = hi << 32 | lo
        if start is None:
            start = stamp
        process = dict(options(body, 20 + ((n + 3) & ~3))).get(0x8001)
        if process is None or processes[int.from_bytes(process, "little")] != "Video Studio":
            continue
        app_frames += 1
        if bounds[0] <= stamp - start < bounds[1]:
            frame = body[20:20 + n]
            check(frame[23] == 17 and len(frame) == n, "UDP frame")
            src, dst = struct.unpack_from(">HH", frame, 34)
            chosen.append([frames, n, src, dst])
    check((frames, app_frames, len(chosen)) == (14240, 7483, expected[0]), "filter counts")
    check(
        chosen[0][0] == 2977 and (chosen[-1], chosen[-2]) == expected[1:],
        "timeline bounds or UDP ports",
    )
    return dict(
        frames=frames,
        video_studio=app_frames,
        selection_frames=len(chosen),
        relative_us=list(bounds),
        first_id=chosen[0][0],
        last_frame_id_bytes_src_dst=chosen[-1],
        preceding=chosen[-2],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    package = parser.parse_args().package
    payload, entries = demo(package)
    print(
        json.dumps(
            dict(
                archive_sha256=sha256(package.read_bytes()).hexdigest(),
                bytes=package.stat().st_size,
                members=entries,
                expected=inspect(payload),
                workbench_drag=inspect(payload, workbench_drag=True),
            ),
            ensure_ascii=False,
            indent=2,
        )
    )
