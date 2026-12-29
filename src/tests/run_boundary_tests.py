#!/usr/bin/env python3
"""Shared cover, capacity and KEY regressions for both CLIs and the web pair."""

import argparse
import re
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(width, height, before=b"", after=b""):
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    pixels = zlib.compress(bytes((width * 3 + 1) * height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + before +
            chunk(b"IDAT", pixels) + after + chunk(b"IEND", b""))


def check(binary, out_binary, work):
    def run(*command, stdin="", success=True):
        result = subprocess.run(command, cwd=work, input=stdin, text=True, timeout=30,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode != (0 if success else 1):
            raise AssertionError(f"{command} failed with {result.returncode}\n{result.stdout}")
        return result.stdout

    cover = work / "cover.png"
    conceal = [binary] if out_binary else [binary, "conceal"]
    (work / "x").write_bytes(b"a")
    cover.write_bytes(png(46, 46))
    report = run(binary, "capsize", cover)
    if "14 bytes available for stored data with a 1-byte filename" not in report:
        raise AssertionError(report)
    log = run(*conceal, "-r", cover, "x")
    key = re.search(r"\[\*\*\*([^*]+)\*\*\*\]", log)[1].replace("-", "--") + "\n"
    image, = work.glob("prdt_*.png")
    if out_binary:
        (work / "key.txt").write_text(key)
        run(out_binary, image, "key.txt")
    else:
        run(binary, "recover", image, stdin=key)
    if (work / "x_1").read_bytes() != b"a":
        raise AssertionError("small-cover recovery mismatch")
    cover.write_bytes(png(10, 10))
    error = run(*conceal, "-r", cover, "x", success=False)
    profile = int(re.search(r"Total encrypted profile size:\s+(\d+)", error)[1])
    if f"capacity by {profile} bytes" not in error:
        raise AssertionError(error)
    print("[PASS] short filenames, repeated separators and zero-capacity deficit")

    for kind, body in ((b"gAMA", struct.pack(">I", 45455)), (b"cHRM", bytes(32)),
                       (b"sBIT", bytes([8] * 3)), (b"sRGB", b"\0"),
                       (b"iCCP", b"profile\0\0" + zlib.compress(bytes(128))),
                       (b"cICP", bytes(4)), (b"mDCV", bytes(24)), (b"cLLI", bytes(8))):
        metadata = chunk(kind, body)
        for before, after, expected in ((metadata * 2, b"", "Duplicate"),
                                        (chunk(b"PLTE", bytes(3)) + metadata, b"", "precede"),
                                        (b"", metadata, "precede")):
            cover.write_bytes(png(46, 46, before, after))
            error = run(binary, "capsize", cover, success=False)
            if expected not in error:
                raise AssertionError(f"{kind}: {error}")
    print("[PASS] duplicate and misplaced colour metadata")

    for width in (3840, 3841):
        cover.write_bytes(png(width, 2160))
        report = run(*conceal, "-m", cover, "x")
        expected = "Mastodon and X-Twitter." if width == 3840 else "X-Twitter only."
        if expected not in report:
            raise AssertionError(report)
    print("[PASS] Mastodon compatibility at and above the pixel limit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out-bin", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.bin.resolve(), args.out_bin and args.out_bin.resolve(), Path(directory))
