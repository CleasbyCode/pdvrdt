#!/usr/bin/env python3
"""Linux end-to-end performance measurements with generated fixtures."""

import argparse
import csv
import filecmp
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib


def cover(path, n, kind):
    def chunk(tag, data):
        crc = zlib.crc32(data, zlib.crc32(tag))
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    def row(y):
        if kind == "gray":
            return bytes(n + 1)
        if kind == "ramp":
            return b"\1" + bytes([y % 256]) * 3 + b"\1\2\3" * (n - 1)
        tile = bytes(v % 256 for x in range(256) for v in (x, y, x + y))
        return b"\0" + tile * (n // 256)

    compressor = zlib.compressobj(3)
    data = b"".join(compressor.compress(row(i)) for i in range(n)) + compressor.flush()
    header = struct.pack(">IIBBBBB", n, n, 8, 0 if kind == "gray" else 2, 0, 0, 0)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) +
                     chunk(b"IDAT", data) + chunk(b"IEND", b""))


def fixtures(root):
    for n, kind in [(256, "ramp"), (4096, "pattern"), (4096, "gray"),
                    (8192, "gray"), (8192, "ramp")]:
        cover(root / f"{kind}{n}.png", n, kind)
    (root / "tiny").write_bytes(b"test")
    (root / "random1").write_bytes(random.Random(18).randbytes(1 << 20))
    block = (b"2026 sample data from benchmark. " * 50000)[:1 << 20]
    (root / "text5").write_bytes(block * 5)
    for mib in (12, 96):
        with (root / f"stored{mib}").open("wb") as output:
            output.write(b"PK\x03\x04")
            output.truncate(mib << 20)


def measure(command, cwd, key=b""):
    # wait4 reports peak RSS for this child independently of earlier runs.
    with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as stdin:
        stdin.write(key)
        stdin.seek(0)
        start = time.monotonic()
        with subprocess.Popen(command, cwd=cwd, stdin=stdin, stdout=log,
                              stderr=subprocess.STDOUT) as child:
            _, status, usage = os.wait4(child.pid, 0)
            elapsed = time.monotonic() - start
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, command)
        log.seek(0)
        cpu = usage.ru_utime + usage.ru_stime
        return log.read(), (round(elapsed * 1000, 2), round(cpu * 1000, 2),
                            round(usage.ru_maxrss / 1024, 2))


def benchmark(root, args, csv_out, trial, binary, web_out):
    def run(stage, command, key=b""):
        log, metrics = measure(command, work, key)
        csv_out.writerow([binary, trial, mode, name, data, stage, *metrics])
        return log

    cases = [
        ("capacity", "gray8192", ""), ("capacity", "ramp8192", ""),
        ("default", "ramp256", "text5"), ("default", "ramp256", "stored96"),
        ("mastodon", "ramp256", "stored12"), ("mastodon", "gray4096", "tiny"),
        ("reddit", "pattern4096", "random1"),
    ]
    for mode, name, data in cases:
        if args.mode and mode not in args.mode:
            continue
        image = root / f"{name}.png"
        with tempfile.TemporaryDirectory(dir=root) as folder:
            work = Path(folder)
            if mode == "capacity":
                run("capsize", [binary, "capsize", image])
                continue
            command = [binary] if web_out else [binary, "conceal"]
            if mode != "default":
                command.append("-" + mode[0])
            log = run("conceal", [*command, image, root / data])
            key = re.search(rb"\[\*\*\*([^*]+)\*\*\*\]", log)[1] + b"\n"
            embedded, = work.glob("prdt_*.png")
            if web_out:
                (work / "key.txt").write_bytes(key)
                run("recover", [web_out, embedded, "key.txt"])
            else:
                run("recover", [binary, "recover", embedded], key)
            if not filecmp.cmp(root / data, work / data, shallow=False):
                raise AssertionError(f"{mode} recovery mismatch for {data}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="Linux CLI or web pdv_in")
    parser.add_argument("--web-out", type=Path, help="web pdv_out paired with pdv_in")
    parser.add_argument("--baseline", type=Path, help="second Linux CLI for comparison")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--mode", action="append",
                        choices=["capacity", "default", "mastodon", "reddit"])
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    binaries = [(args.bin.resolve(), args.web_out.resolve() if args.web_out else None)]
    if args.baseline:
        binaries.append((args.baseline.resolve(), None))
    writer = csv.writer(sys.stdout)
    writer.writerow(["binary", "trial", "mode", "cover", "payload", "operation",
                     "wall_ms", "cpu_ms", "peak_rss_mib"])
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        fixtures(root)
        for trial in range(1, args.runs + 1):
            for binary, web_out in binaries:
                benchmark(root, args, writer, trial, binary, web_out)
            binaries.reverse()


if __name__ == "__main__":
    main()
