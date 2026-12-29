#!/usr/bin/env python3
"""What an image shows without its KEY, and how much of one recover will read.

The encrypted frames' lengths are stored in the clear, so the filename must not
have a frame of its own, nor show up as a short frame anywhere but at the end.
An image without a default-mode payload is read whole, so its size is limited.
"""

import argparse
import random
import re
import resource
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

TESTS = Path(__file__).resolve().parent
COVER = TESTS / "testdata/covers/cover.png"
AUTH_TAG = 17
FULL_FRAME = 1024 * 1024 + AUTH_TAG
TOO_LARGE = "too large to be a Mastodon or Reddit one"


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(body, zlib.crc32(kind)))


def chunks(png):
    pos = 8
    while pos < len(png):
        length, kind = struct.unpack(">I4s", png[pos:pos + 8])
        yield kind, png[pos + 8:pos + 8 + length]
        pos += 12 + length


def frame_lengths(png):
    """The payload's frame lengths, read as anyone holding the image could."""
    for kind, body in chunks(png):
        if kind == b"IDAT" and body.startswith(b"\x78\x5e\x5c"):
            profile = body
        elif kind == b"iCCP" and body.startswith(b"icc\0\0"):
            profile = zlib.decompress(body[5:])
        else:
            continue
        metadata = profile.index(b"KDF3")
        stream_header = profile[metadata + 24:metadata + 48]
        # The ciphertext opens with a second copy of the stream header.
        pos = profile.index(stream_header, metadata + 48) + len(stream_header)
        lengths = []
        while pos < len(profile):
            (length,) = struct.unpack(">I", profile[pos:pos + 4])
            lengths.append(length)
            pos += 4 + length
        assert pos == len(profile), "the frames do not end with the profile"
        return lengths
    raise AssertionError("no payload chunk found")


class Programs:
    def __init__(self, args):
        self.bin, self.out_bin = args.bin, args.out_bin

    def run(self, command, work, stdin="", memory_limit=None):
        """Run a command, its address space limited to `memory_limit` bytes if given."""
        def limit():
            if memory_limit:
                resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
        result = subprocess.run(
            [str(part) for part in command], cwd=work, input=stdin.encode(), preexec_fn=limit,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        log = result.stdout.decode(errors="replace")
        if "Sanitizer" in log or "runtime error:" in log:
            raise AssertionError(f"sanitizer diagnostic:\n{log}")
        return result.returncode, log

    def conceal(self, work, *arguments):
        command = [self.bin] if self.out_bin else [self.bin, "conceal"]
        code, log = self.run([*command, *arguments], work)
        key = re.search(r"\[\*\*\*(.+?)\*\*\*\]", log)
        image = re.search(r"PNG image: (prdt_\d+\.png)", log)
        assert code == 0 and key and image, f"conceal failed:\n{log}"
        return work / image[1], key[1]

    def recover(self, work, image, key, memory_limit=None):
        if self.out_bin:
            (work / "key.txt").write_text(key + "\n")
            return self.run([self.out_bin, image, "key.txt"], work, "", memory_limit)
        return self.run([self.bin, "recover", image], work, key + "\n", memory_limit)


def check_frames(programs, work, options, name, data):
    (work / name).write_bytes(data)
    image, key = programs.conceal(work, *options, COVER, name)
    lengths = frame_lengths(image.read_bytes())
    assert lengths[-1] == AUTH_TAG, f"the last frame is not empty: {lengths}"
    assert all(length == FULL_FRAME for length in lengths[:-2]), f"a short frame before the end: {lengths}"
    assert AUTH_TAG < lengths[-2] <= FULL_FRAME, f"bad last data frame: {lengths}"
    out = work / "out"
    out.mkdir()
    code, log = programs.recover(out, image, key)
    assert code == 0 and (out / name).read_bytes() == data, f"recovery failed:\n{log}"


def check_junk_refused(programs, work, sanitized):
    pixels = zlib.compress(bytes((68 * 3 + 1) * 68))
    with open(work / "junk.png", "wb") as png:
        png.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 68, 68, 8, 2, 0, 0, 0)))
        png.write(chunk(b"tEXt", bytes(200 * 1024 * 1024)))
        png.write(chunk(b"IDAT", pixels) + chunk(b"IEND", b""))
    # Too little memory to read the image (the sanitizers reserve far more).
    code, log = programs.recover(work, work / "junk.png", "112d-rXXU-ifSr-RnXL-GbXg-8Eyf",
                                 None if sanitized else 150 * 1024 * 1024)
    assert code == 1 and TOO_LARGE in log, f"exit {code}:\n{log}"


def check_large_carrier(programs, work):
    """A Reddit image saved again without compression is large, but genuine."""
    side = 4800
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
    row = b"\0" + bytes(x // 40 + 60 for x in range(side) for _ in range(3))
    signature = b"\x89PNG\r\n\x1a\n"
    (work / "cover.png").write_bytes(
        signature + ihdr + chunk(b"IDAT", zlib.compress(row * side)) + chunk(b"IEND", b""))
    (work / "note.txt").write_bytes(b"still here\n" * 40)
    image, key = programs.conceal(work, "-r", "cover.png", "note.txt")
    pixels = zlib.decompress(b"".join(body for kind, body in chunks(image.read_bytes()) if kind == b"IDAT"))
    large = work / "large.png"
    large.write_bytes(signature + ihdr + chunk(b"IDAT", zlib.compress(pixels, 0)) + chunk(b"IEND", b""))
    assert large.stat().st_size > 64 * 1024 * 1024, "the test image is not over the fixed limit"
    out = work / "out"
    out.mkdir()
    code, log = programs.recover(out, large, key)
    assert code == 0 and (out / "note.txt").read_bytes() == b"still here\n" * 40, f"exit {code}:\n{log}"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", type=Path, required=True, help="pdvrdt, pdvrdt-rs or the web build's pdv_in")
    parser.add_argument("--out-bin", type=Path, help="the web build's pdv_out")
    args = parser.parse_args()
    args.bin = args.bin.resolve()
    args.out_bin = args.out_bin.resolve() if args.out_bin else None
    programs = Programs(args)
    sanitized = b"__asan_init" in args.bin.read_bytes()

    rng = random.Random(7)
    small = b"a short note\n" * 20
    stored = b"\x1f\x8b\x08\x00" + rng.randbytes(3 * 1024 * 1024 + 500)
    deflated = "".join(f"{i},{rng.random()}\n" for i in range(330000)).encode()
    cases = []
    for mode, options in (("default", ()), ("mastodon", ("-m",))):
        for label, name, data in (
                ("short_name", "a.txt", small), ("long_name", "a-longer-name.txt", small),
                ("stored", "stored.gz", stored), ("deflated", "table.csv", deflated)):
            cases.append((f"frames_{mode}_{label}", check_frames, (options, name, data)))
    cases.append(("oversized_image_refused", check_junk_refused, (sanitized,)))
    cases.append(("uncompressed_reddit_image", check_large_carrier, ()))

    failed = 0
    for name, function, arguments in cases:
        with tempfile.TemporaryDirectory(prefix="pdvrdt-privacy-") as temporary:
            try:
                function(programs, Path(temporary), *arguments)
                print(f"[PASS] {name}", flush=True)
            except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
                failed += 1
                print(f"[FAIL] {name}: {error}", flush=True)
    print(f"Payload privacy tests: {len(cases) - failed} passed, {failed} failed.")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
