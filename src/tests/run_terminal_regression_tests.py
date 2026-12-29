#!/usr/bin/env python3
"""PTY regressions for masked KEY entry and signal-safe terminal restoration."""

import argparse
import os
import pty
import select
import signal
import subprocess
import termios
import time
from pathlib import Path


def read_until(master_fd: int, needle: bytes, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    output = bytearray()
    while needle not in output and time.monotonic() < deadline:
        ready, _, _ = select.select([master_fd], [], [], max(0.0, deadline - time.monotonic()))
        if not ready:
            break
        try:
            chunk = os.read(master_fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        output.extend(chunk)
    return bytes(output)


def start_recovery(binary: Path, image: Path, prompt_text: bytes = b"KEY: ", vmin=1, vtime=0):
    master_fd, slave_fd = pty.openpty()
    original = termios.tcgetattr(slave_fd)
    original[6][termios.VMIN] = vmin
    original[6][termios.VTIME] = vtime
    termios.tcsetattr(slave_fd, termios.TCSANOW, original)
    original = termios.tcgetattr(slave_fd)
    process = subprocess.Popen(
        [str(binary), "recover", str(image)],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    prompt = read_until(master_fd, prompt_text, 5.0)
    if prompt_text not in prompt:
        process.kill()
        process.wait()
        os.close(master_fd)
        os.close(slave_fd)
        raise AssertionError(f"{prompt_text!r} prompt not observed: {prompt!r}")
    return process, master_fd, slave_fd, original, prompt


def assert_restored(slave_fd: int, original, label: str):
    current = termios.tcgetattr(slave_fd)
    mask = termios.ECHO | termios.ICANON
    if current[3] & mask != original[3] & mask:
        raise AssertionError(f"{label}: ECHO/ICANON were not restored")


def test_signal(binary: Path, image: Path, signal_number: int):
    process, master_fd, slave_fd, original, _ = start_recovery(binary, image)
    try:
        active = termios.tcgetattr(slave_fd)
        if active[3] & (termios.ECHO | termios.ICANON):
            raise AssertionError(f"signal {signal_number}: secure KEY modes were not active")
        os.kill(process.pid, signal_number)

        if signal_number == signal.SIGTSTP:
            # Job-control stop signals can be discarded for an orphaned process
            # group (as in some CI harnesses). In either case, pdvrdt must restore
            # the terminal before the stop is acted upon or KEY entry aborts.
            time.sleep(0.1)
            assert_restored(slave_fd, original, "signal SIGTSTP")
            try:
                os.kill(process.pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
            return_code = process.wait(timeout=5.0)
            if return_code == 0:
                raise AssertionError("SIGTSTP: KEY entry resumed instead of aborting safely")
            return

        return_code = process.wait(timeout=5.0)
        if return_code != -signal_number:
            raise AssertionError(
                f"signal {signal_number}: expected {-signal_number}, got {return_code}")
        assert_restored(slave_fd, original, f"signal {signal_number}")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master_fd)
        os.close(slave_fd)


def test_masking(binary: Path, image: Path):
    # An old-style numeric PIN: masked like any entry, then refused as a
    # malformed KEY before any key derivation.
    digits = b"987654321"
    process, master_fd, slave_fd, original, output = start_recovery(binary, image, vmin=0, vtime=3)
    try:
        active = termios.tcgetattr(slave_fd)[6]
        if (active[termios.VMIN], active[termios.VTIME]) != (1, 0):
            raise AssertionError("single-byte terminal input was not configured")
        os.write(master_fd, digits + b"\n")
        output += read_until(master_fd, b"well-formed recovery KEY", 10.0)
        return_code = process.wait(timeout=10.0)
        # Drain messages emitted after the recovery error, including sanitizer
        # diagnostics at process exit. An empty needle would skip this read.
        output += read_until(master_fd, b"\x00", 0.1)
        if return_code == 0:
            raise AssertionError("numeric PIN unexpectedly succeeded")
        if any(marker in output for marker in
               (b"AddressSanitizer", b"LeakSanitizer", b"runtime error:")):
            raise AssertionError(f"sanitizer failure during KEY entry: {output!r}")
        if b"KEY Entry Error: That is not a well-formed recovery KEY" not in output:
            raise AssertionError(f"numeric PIN was not refused as a malformed KEY: {output!r}")
        if digits in output:
            raise AssertionError(f"terminal echoed the raw entry: {output!r}")
        if b"*" * len(digits) not in output:
            raise AssertionError(f"masked feedback was not observed: {output!r}")
        assert_restored(slave_fd, original, "numeric-PIN refusal")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master_fd)
        os.close(slave_fd)


def test_key_masking(binary: Path, image: Path):
    # A KEY with its last character changed: the check catches the typo before
    # any key derivation. The dashes are echoed, every other character masked.
    typo = b"WNwr-hwLw-drpx-PKAt-wcLA-gcMR"
    process, master_fd, slave_fd, original, output = start_recovery(binary, image, vmin=4, vtime=0)
    try:
        # Repeated separators must reach the checksum check. Undo one extra dash.
        os.write(master_fd, typo.replace(b"-", b"--") + b"-\x7f\n")
        output += read_until(master_fd, b"has a typo", 10.0)
        return_code = process.wait(timeout=10.0)
        output += read_until(master_fd, b"\x00", 0.1)
        if return_code == 0:
            raise AssertionError("mistyped KEY unexpectedly succeeded")
        if b"KEY Entry Error: That KEY has a typo" not in output:
            raise AssertionError(f"KEY typo was not reported: {output!r}")
        if any(marker in output for marker in
               (b"AddressSanitizer", b"LeakSanitizer", b"runtime error:")):
            raise AssertionError(f"sanitizer failure during KEY entry: {output!r}")
        for group in typo.split(b"-"):
            if group in output:
                raise AssertionError(f"terminal echoed part of the KEY: {output!r}")
        if b"-".join([b"****"] * 6) not in output:
            raise AssertionError(f"grouped KEY mask was not observed: {output!r}")
        assert_restored(slave_fd, original, "KEY typo completion")
        if termios.tcgetattr(slave_fd)[6] != original[6]:
            raise AssertionError("terminal control characters were not restored")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master_fd)
        os.close(slave_fd)


def test_stop_and_resume(binary: Path, image: Path):
    # The shell turns echo back on while the job is stopped. After SIGCONT it
    # must be off again, the prompt redrawn, and the entry so far kept.
    process, master_fd, slave_fd, original, _ = start_recovery(binary, image)
    try:
        os.write(master_fd, b"98-7")
        read_until(master_fd, b"**-*", 5.0)
        os.kill(process.pid, signal.SIGSTOP)
        os.waitpid(process.pid, os.WUNTRACED)
        termios.tcsetattr(slave_fd, termios.TCSANOW, original)
        os.kill(process.pid, signal.SIGCONT)
        output = read_until(master_fd, b"KEY: **-*", 5.0)
        if b"KEY: **-*" not in output:
            raise AssertionError(f"prompt was not redrawn after resume: {output!r}")
        if termios.tcgetattr(slave_fd)[3] & (termios.ECHO | termios.ICANON):
            raise AssertionError("secure KEY modes were not restored after resume")
        os.write(master_fd, b"654\n")
        output = read_until(master_fd, b"well-formed recovery KEY", 10.0)
        if process.wait(timeout=10.0) == 0 or b"654" in output or b"***" not in output:
            raise AssertionError(f"KEY entry did not continue masked after resume: {output!r}")
        assert_restored(slave_fd, original, "stop and resume")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master_fd)
        os.close(slave_fd)


def test_signal_while_output_paused(binary: Path, image: Path):
    # Ctrl-S pauses output, so the mask of the next key cannot be written; a
    # terminating signal must still get through.
    process, master_fd, slave_fd, original, _ = start_recovery(binary, image)
    try:
        os.write(master_fd, b"\x13")
        time.sleep(0.1)
        os.write(master_fd, b"9")
        time.sleep(0.2)
        os.kill(process.pid, signal.SIGTERM)
        return_code = process.wait(timeout=5.0)
        if return_code != -signal.SIGTERM:
            raise AssertionError(f"paused output: expected {-signal.SIGTERM}, got {return_code}")
        assert_restored(slave_fd, original, "SIGTERM with output paused")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master_fd)
        os.close(slave_fd)


def test_broken_stdout(binary: Path, image: Path, stage: str):
    master_fd, slave_fd = pty.openpty()
    original = termios.tcgetattr(slave_fd)
    read_fd, write_fd = os.pipe()
    process = None
    try:
        if stage == "prompt":
            # Close the reader before exec, so SIGPIPE is guaranteed at the
            # first stdout write (the "Image file:" line, before the KEY
            # prompt). The later stages break the prompt's own writes.
            os.close(read_fd)
            read_fd = -1
        process = subprocess.Popen(
            [str(binary), "recover", str(image)],
            stdin=slave_fd,
            stdout=write_fd,
            stderr=slave_fd,
            close_fds=True,
            restore_signals=True,
        )
        os.close(write_fd)
        write_fd = -1
        if stage != "prompt":
            output = read_until(read_fd, b"KEY: ", 5.0)
            if b"KEY: " not in output:
                raise AssertionError(f"broken stdout at {stage}: KEY prompt not observed")
            active = termios.tcgetattr(slave_fd)
            if active[3] & (termios.ECHO | termios.ICANON):
                raise AssertionError(f"broken stdout at {stage}: secure KEY modes were not active")
            if stage in ("backspace", "newline"):
                os.write(master_fd, b"9")
                masked = read_until(read_fd, b"*", 5.0)
                if b"*" not in masked or b"9" in masked:
                    raise AssertionError(f"broken stdout at {stage}: masked feedback not observed")
            # Observing the flushed prompt/mask synchronizes with the child.
            # Only after all readers are closed do we trigger its next write.
            os.close(read_fd)
            read_fd = -1
            os.write(master_fd, {"digit": b"9", "backspace": b"\x7f", "newline": b"\n"}[stage])

        return_code = process.wait(timeout=5.0)
        if return_code != -signal.SIGPIPE:
            raise AssertionError(
                f"broken stdout at {stage}: expected {-signal.SIGPIPE}, got {return_code}")
        assert_restored(slave_fd, original, f"broken stdout at {stage}")
        if b"9" in read_until(master_fd, b"\x00", 0.1):
            raise AssertionError(f"broken stdout at {stage}: terminal echoed KEY input")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        for fd in (read_fd, write_fd, master_fd, slave_fd):
            if fd >= 0:
                os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default=None)
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    binary = Path(args.bin).resolve() if args.bin else root / "pdvrdt"
    image = root / "tests/golden/key_default_text/embedded.png"
    if not os.access(binary, os.X_OK):
        parser.error(f"binary is not executable: {binary}")

    for signal_number in (
        signal.SIGINT,
        signal.SIGTERM,
        signal.SIGHUP,
        signal.SIGQUIT,
        signal.SIGPIPE,
        signal.SIGTSTP,
    ):
        test_signal(binary, image, signal_number)
        print(f"[PASS] terminal restored before {signal.Signals(signal_number).name} re-delivery")
    test_masking(binary, image)
    print("[PASS] a numeric PIN is masked, refused as a malformed KEY, and terminal modes are restored")
    test_key_masking(binary, image)
    print("[PASS] KEY input is masked by group, a typo is caught, and terminal modes are restored")
    test_stop_and_resume(binary, image)
    print("[PASS] a stopped and resumed KEY entry is masked again and continues")
    test_signal_while_output_paused(binary, image)
    print("[PASS] SIGTERM ends KEY entry while terminal output is paused")
    for stage in ("prompt", "digit", "backspace", "newline"):
        test_broken_stdout(binary, image, stage)
        print(f"[PASS] terminal restored before broken stdout terminates at KEY {stage}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
