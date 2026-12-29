#!/usr/bin/env python3
"""Conceal and recover where the system refuses features pdvrdt prefers.

Require atomic publication, or a clean failure if no safe primitive exists,
and refused worker threads must only cost speed. An LD_PRELOAD shim
(degraded_system_shim.cpp) does the refusing.

  --bin X                  the CLI (C++ or Rust)
  --bin PDV_IN --out-bin PDV_OUT   the web pair
"""

import argparse
import hashlib
import os
import re
import resource
import subprocess
import tempfile
from pathlib import Path

TESTS = Path(__file__).resolve().parent
COVER = TESTS / "testdata/covers/cover.png"
KEY_RE = re.compile(r"\[\*\*\*([^*]+)\*\*\*\]")

CASES = [
    ("no O_TMPFILE", "tmpfile", ""),
    ("no O_TMPFILE or RENAME_NOREPLACE", "tmpfile,rename", ""),
    ("no O_TMPFILE, RENAME_NOREPLACE or hard links", "tmpfile,rename,link", ""),
    ("no O_TMPFILE or RENAME_NOREPLACE, Mastodon", "tmpfile,rename", "-m"),
    ("no worker threads, Reddit", "threads", "-r"),
    ("no worker threads, large payload", "threads", ""),
]


def run(args, work, shim, features, stdin=""):
    log = work / "refused.log"
    env = dict(os.environ, LD_PRELOAD=str(shim), PDVRDT_DEGRADED=features, PDVRDT_DEGRADED_LOG=str(log))
    # An ASan build must be told that the shim may load before its runtime.
    env["ASAN_OPTIONS"] = env.get("ASAN_OPTIONS", "") + ":verify_asan_link_order=0"
    result = subprocess.run([str(a) for a in args], cwd=work, env=env, input=stdin, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    if features == "tmpfile,rename,link":
        if result.returncode != 1 or "Hard link failed" not in result.stdout:
            raise AssertionError(f"expected atomic publication refusal: {result.stdout}")
    elif result.returncode != 0:
        raise AssertionError(f"exit {result.returncode}:\n{result.stdout}")
    refused = set(log.read_text().split()) if log.exists() else set()
    log.unlink(missing_ok=True)
    # On one CPU no worker thread is ever asked for.
    single_cpu = features == "threads" and len(os.sched_getaffinity(0)) == 1
    if refused != set(features.split(",")) and not single_cpu:
        raise AssertionError(f"expected refusals {features}, saw {sorted(refused)}")
    return result.stdout


def check(args, shim, root, index, features, option):
    work = root / f"case{index}"
    work.mkdir()
    payload = root / f"payload{index}.txt"
    # Above 64 MiB a default-mode payload is deflated on worker threads.
    large = features == "threads" and not option
    if option == "-r":
        # Incompressible, so that recovery has enough groups to split.
        payload.write_bytes(b"".join(hashlib.sha256(bytes([i])).digest() for i in range(28)))
    else:
        payload.write_bytes(b"degraded system payload\n" * (2_900_000 if large else 40))
    head = [args.bin] if args.out_bin else [args.bin, "conceal"]
    log = run(head + ([option] if option else []) + [COVER, payload], work, shim, features)
    blocked = features == "tmpfile,rename,link"
    if blocked:
        if list(work.iterdir()):
            raise AssertionError("failed concealment left output behind")
        # Produce a valid input using the working hard-link fallback.
        log = run(head + [COVER, payload], work, shim, "tmpfile,rename")
    images = list(work.iterdir())
    if len(images) != 1 or not images[0].name.startswith("prdt_"):
        raise AssertionError(f"unexpected files after conceal: {images}")
    key = KEY_RE.search(log)[1]

    # The name is taken, so recovery must number its output, not replace it.
    taken = work / payload.name
    taken.write_bytes(b"existing file")
    if args.out_bin:
        (work / "key.txt").write_text(key + "\n")
        command, stdin = [args.out_bin, images[0], work / "key.txt"], ""
    else:
        command, stdin = [args.bin, "recover", images[0]], key + "\n"
    if option == "" and "threads" in features:
        subprocess.run([str(a) for a in command], cwd=work, input=stdin, text=True,
                       stdout=subprocess.DEVNULL, check=True, timeout=120)
    else:
        run(command, work, shim, features, stdin)
    recovered = work / f"payload{index}_1.txt"
    if taken.read_bytes() != b"existing file":
        raise AssertionError("an existing file was replaced")
    if blocked and recovered.exists():
        raise AssertionError("failed recovery published a placeholder")
    if not blocked and (not recovered.is_file() or recovered.read_bytes() != payload.read_bytes()):
        raise AssertionError("the payload was not recovered intact")
    extra = {p.name for p in work.iterdir()} - {images[0].name, taken.name, recovered.name, "key.txt"}
    if extra:
        raise AssertionError(f"files left behind: {extra}")


def check_tight_memory(args, root):
    # The keys derived in the background must not take the memory the cover
    # needs. ASan reserves terabytes of address space, so it cannot run this.
    if b"__asan_init" in args.bin.read_bytes():
        return
    payload = root / "tight.txt"
    payload.write_bytes(b"tight memory\n")
    for mib in range(110, 211, 20):
        work = root / f"tight{mib}"
        work.mkdir()
        head = [args.bin] if args.out_bin else [args.bin, "conceal"]
        result = subprocess.run(
            head + ["-r", COVER, payload], cwd=work, text=True, timeout=120,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (mib << 20, mib << 20)))
        if result.returncode != 0:
            raise AssertionError(f"-r failed under {mib} MiB:\n{result.stdout}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", type=Path, default=TESTS.parent / "pdvrdt")
    parser.add_argument("--out-bin", type=Path)
    args = parser.parse_args()
    args.bin = args.bin.resolve()
    args.out_bin = args.out_bin and args.out_bin.resolve()

    failed = 0
    with tempfile.TemporaryDirectory(prefix="pdvrdt-degraded-") as temporary:
        root = Path(temporary)
        shim = root / "shim.so"
        subprocess.run([os.environ.get("CXX", "g++"), "-std=c++23", "-shared", "-fPIC", "-Wall",
                        str(TESTS / "degraded_system_shim.cpp"), "-ldl", "-o", str(shim)], check=True)
        for index, (label, features, option) in enumerate(CASES):
            try:
                check(args, shim, root, index, features, option)
                print(f"[PASS] {label}", flush=True)
            except (AssertionError, OSError, subprocess.SubprocessError) as error:
                failed += 1
                print(f"[FAIL] {label}: {error}", flush=True)
        try:
            check_tight_memory(args, root)
            print("[PASS] tight address-space limit, Reddit", flush=True)
        except (AssertionError, OSError, subprocess.SubprocessError) as error:
            failed += 1
            print(f"[FAIL] tight address-space limit, Reddit: {error}", flush=True)
    print(f"Degraded system checks: {len(CASES) + 1 - failed} passed, {failed} failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
