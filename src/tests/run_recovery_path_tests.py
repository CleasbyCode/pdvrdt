#!/usr/bin/env python3
"""Recovery regressions using pre-existing golden images: filename collisions, and
default-mode images whose chunks someone has altered."""

import argparse
import csv
import os
import stat
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path


TESTS = Path(__file__).resolve().parent
FIXTURES = ("key_default_text", "key_mastodon_text", "reddit_v4_even_domain", "key_default_bin")
SCENARIOS = (
    "missing", "dangling_base", "dangling_suffix", "valid_symlink",
    "symlink_loop", "regular_file", "directory",
)
SENTINEL = b"existing data must survive recovery\x00\xff"


def snapshot(path):
    """Inspect each entry without following links, including dangling/loop links."""
    info = path.lstat()
    metadata = (info.st_dev, info.st_ino, info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        return metadata, os.readlink(path)
    if stat.S_ISDIR(info.st_mode):
        return metadata, {entry.name: snapshot(entry) for entry in path.iterdir()}
    if stat.S_ISREG(info.st_mode):
        return metadata, path.read_bytes()
    raise AssertionError(f"unexpected file type: {path}")


def prepare(work, filename, scenario):
    base = work / filename
    first = work / f"{base.stem}_1{base.suffix}"
    second = work / f"{base.stem}_2{base.suffix}"
    if scenario == "missing":
        return base
    if scenario == "dangling_base":
        base.symlink_to("absent-target")
    elif scenario == "dangling_suffix":
        base.write_bytes(SENTINEL)
        first.symlink_to("absent-target")
        return second
    elif scenario == "valid_symlink":
        (work / "existing-target").write_bytes(SENTINEL)
        base.symlink_to("existing-target")
    elif scenario == "symlink_loop":
        base.symlink_to(base.name)
    elif scenario == "regular_file":
        base.write_bytes(SENTINEL)
    elif scenario == "directory":
        base.mkdir()
        (base / "keep.bin").write_bytes(SENTINEL)
    else:
        raise AssertionError(f"unknown scenario: {scenario}")
    return first


def run_case(binary, fixture, scenario):
    payload = TESTS / fixture["payload_rel"]
    image = TESTS / fixture["golden_rel"]
    with tempfile.TemporaryDirectory(prefix="pdvrdt-recovery-path-") as temp:
        work = Path(temp)
        output = prepare(work, payload.name, scenario)
        before = {entry.name: snapshot(entry) for entry in work.iterdir()}
        result = subprocess.run(
            [str(binary), "recover", str(image)], cwd=work,
            input=fixture["key"] + "\n", text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
        )
        log = result.stdout
        if any(marker in log for marker in (
                "AddressSanitizer", "LeakSanitizer", "UndefinedBehaviorSanitizer",
                "runtime error:")):
            raise AssertionError(f"sanitizer diagnostic:\n{log}")
        for name, original in before.items():
            if snapshot(work / name) != original:
                raise AssertionError(f"existing entry changed: {name}")
        new_names = {entry.name for entry in work.iterdir()} - before.keys()
        expected_names = {output.name} if result.returncode == 0 else set()
        if new_names != expected_names:
            raise AssertionError(f"unexpected output or staged leftovers: {new_names}")
        if result.returncode != 0:
            raise AssertionError(f"recovery exited {result.returncode}:\n{log}")
        info = output.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise AssertionError("recovered output must be a regular file with mode 600")
        if output.read_bytes() != payload.read_bytes():
            raise AssertionError("recovered payload differs from golden bytes")
        if f"Writing output file...\n ✓ {output.name} (" not in log:
            raise AssertionError(f"recovery did not report the expected filename:\n{log}")


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def altered_images(image, mastodon_image):
    """(label, image bytes, expected error or None) for a default-mode image."""
    after_ihdr, before_iend = 33, len(image) - 12
    # An ordinary profile, then one over the 16 MiB a Mastodon payload can have.
    profile = chunk(b"iCCP", b"abc\0\0" + zlib.compress(b"profile"))
    huge = chunk(b"iCCP", b"abc\0\0" + zlib.compress(b"profile") + bytes(17 << 20))
    at = image.rindex(b"IDAT\x78\x5e\x5c") - 4
    length, = struct.unpack(">I", image[at:at + 4])
    payload = image[at:at + 12 + length]

    # Build a >16 MiB valid Mastodon iCCP chunk by padding a real Mastodon
    # profile and storing it with level 0, then combine it with a default IDAT.
    m_pos = 8
    m_iccp_body = None
    while m_pos < len(mastodon_image):
        m_len, = struct.unpack(">I", mastodon_image[m_pos:m_pos + 4])
        m_kind = mastodon_image[m_pos + 4:m_pos + 8]
        if m_kind == b"iCCP":
            m_iccp_body = mastodon_image[m_pos + 8:m_pos + 8 + m_len]
            break
        m_pos += 12 + m_len
    assert m_iccp_body is not None and m_iccp_body.startswith(b"icc\0\0")
    padded_profile = zlib.decompress(m_iccp_body[5:]) + bytes(17 << 20)
    big_mastodon_iccp = chunk(b"iCCP", b"icc\0\0" + zlib.compress(padded_profile, 0))
    pad_65m = chunk(b"tEXt", b"k\0" + bytes(65 << 20))

    def insert(extra):
        return image[:after_ihdr] + extra + image[after_ihdr:]

    damaged = bytearray(image)
    damaged[at + 8 + length] ^= 1  # the payload chunk's CRC

    # Truncate the final empty TAG_FINAL frame from the default-mode IDAT payload
    # while keeping a valid PNG chunk length and CRC: recovery must reject it
    # during pre-verification without publishing or leaking output.
    payload_body = image[at + 8:at + 8 + length]
    truncated_body = payload_body[:-21]  # strip 4-byte len + 17-byte empty TAG_FINAL frame
    truncated = image[:at] + chunk(b"IDAT", truncated_body) + image[at + 12 + length:]

    return (
        ("ordinary iCCP", insert(profile), None),
        ("17 MiB iCCP", insert(huge), None),
        ("trailing bytes", image + b"junk", None),
        ("two iCCP", insert(profile + profile), "Duplicate iCCP chunk"),
        ("two iCCP, one of 17 MiB", insert(huge + profile), "Duplicate iCCP chunk"),
        ("two payloads", image[:before_iend] + payload + image[before_iend:],
         "Multiple embedded payloads detected"),
        ("two payloads over 64 MiB",
         image[:after_ihdr] + pad_65m + image[after_ihdr:before_iend] + payload + image[before_iend:],
         "Multiple embedded payloads detected"),
        ("17 MiB Mastodon iCCP plus IDAT payload", insert(big_mastodon_iccp),
         "Multiple embedded payloads detected"),
        ("damaged payload CRC", bytes(damaged), "Corrupt PNG chunk CRC"),
        ("truncated final frame", truncated, "Invalid recovery KEY or file is corrupt"),
        ("missing IEND", image[:before_iend], "Missing IEND"),
    )


def run_altered(binary, fixture, image, expected_error):
    payload = TESTS / fixture["payload_rel"]
    with tempfile.TemporaryDirectory(prefix="pdvrdt-recovery-path-") as temp:
        work = Path(temp)
        (work / "in.png").write_bytes(image)
        result = subprocess.run(
            [str(binary), "recover", "in.png"], cwd=work, input=fixture["key"] + "\n", text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        names = {entry.name for entry in work.iterdir()} - {"in.png"}
        if expected_error is None:
            if result.returncode != 0 or names != {payload.name}:
                raise AssertionError(f"not recovered:\n{result.stdout}")
            if (work / payload.name).read_bytes() != payload.read_bytes():
                raise AssertionError("recovered payload differs from golden bytes")
        elif result.returncode != 1 or names or expected_error not in result.stdout:
            raise AssertionError(f"expected {expected_error!r}:\n{result.stdout}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default=os.environ.get("PDVRDT_BIN", TESTS.parent / "pdvrdt"),
                        type=Path, help="existing pdvrdt binary (default: ../pdvrdt)")
    args = parser.parse_args()
    binary = args.bin.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error(f"binary is missing or not executable: {binary}")
    with (TESTS / "golden/manifest.tsv").open(newline="") as manifest:
        fixtures = {row["case_id"]: row for row in csv.DictReader(manifest, delimiter="\t")}
    passed = failed = 0
    for case_id in FIXTURES:
        for scenario in SCENARIOS:
            label = f"{case_id}/{scenario}"
            try:
                run_case(binary, fixtures[case_id], scenario)
            except (AssertionError, OSError, subprocess.TimeoutExpired) as error:
                print(f"[FAIL] {label}: {error}", flush=True)
                failed += 1
            else:
                print(f"[PASS] {label}", flush=True)
                passed += 1
    default = fixtures["key_default_text"]
    mastodon = fixtures["key_mastodon_text"]
    for name, image, expected_error in altered_images(
            (TESTS / default["golden_rel"]).read_bytes(),
            (TESTS / mastodon["golden_rel"]).read_bytes()):
        try:
            run_altered(binary, default, image, expected_error)
        except (AssertionError, OSError, subprocess.TimeoutExpired) as error:
            print(f"[FAIL] altered/{name}: {error}", flush=True)
            failed += 1
        else:
            print(f"[PASS] altered/{name}", flush=True)
            passed += 1
    print(f"Recovery path checks: {passed} passed, {failed} failed.")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
