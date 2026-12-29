#!/bin/bash
# Create deterministic payloads and a cover PNG for pdvrdt golden-file tests.
#
# Dependencies: python3 (emits deterministic RGBA cover PNGs and seeded payloads
# using the standard library only, so no external image tooling is required).
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA="$TESTS/testdata"
mkdir -p "$DATA/covers" "$DATA/payloads"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Missing required command: $1" >&2
        exit 1
    fi
}

need_cmd python3

# --- Cover PNGs ------------------------------------------------------------
# RGBA gradients with well over 256 distinct colours, so optimizeImage keeps
# them truecolor (exercising the strip-and-copy path rather than palette
# conversion). Emitted via Python's built-in zlib/struct so the fixtures need no
# external image tooling.
#
# The two sizes are chosen for their Reddit *carrier domain* parity, not
# arbitrarily. The carrier permutes sample positions with a Feistel network
# over the smallest power-of-two domain holding the RGB sample count, and an
# odd bit length there leaves the two Feistel halves unequal -- a distinct code
# path, and under carrier scheme 1 a different permutation entirely:
#
#   cover.png             128x128 -> 49152 samples -> 16 bits (even)
#   cover_odd_domain.png  150x150 -> 67500 samples -> 17 bits (odd)
#
# Only cover.png existed when the scheme-1 permutation was replaced, so the
# whole suite stayed green while every odd-domain carrier position moved. The
# parity check at the end of this script asserts both, so regenerating either
# fixture at other dimensions fails loudly instead of quietly retiring the
# coverage.
make_cover() {
    local out="$1" w="$2" h="$3"
    if [[ -f "$out" ]]; then
        return 0
    fi
    python3 - "$out" "$w" "$h" <<'PY'
import struct, sys, zlib
from pathlib import Path

out, w, h = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])

def chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data, zlib.crc32(tag)) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

rows = bytearray()
for y in range(h):
    rows.append(0)
    for x in range(w):
        rows.extend(((x * 3 + y) & 0xFF, (y * 5 + x) & 0xFF, (x + y * 2) & 0xFF, 255))

ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b"")
out.write_bytes(png)
PY
}

make_cover "$DATA/covers/cover.png" 128 128
make_cover "$DATA/covers/cover_odd_domain.png" 150 150

# --- Deterministic payloads -----------------------------------------------
# Seeded RNG so bytes are reproducible across runs and machines.
# payload_stored.gz starts with the gzip signature (1F 8B; the rest is random
# bytes), which pdvrdt's header check reads as already compressed, so the
# payload is stored with Z_NO_COMPRESSION instead of deflated.
DATA="$DATA" python3 - <<'PY'
import os, random
from pathlib import Path

root = Path(os.environ["DATA"]) / "payloads"
root.mkdir(parents=True, exist_ok=True)

text = root / "payload_text.txt"
if not text.exists():
    text.write_bytes(
        b"pdvrdt golden test payload.\n"
        b"The quick brown fox jumps over the lazy dog.\n"
        b"Line three.\n"
    )

# name: (size, seed, leading signature bytes)
specs = {
    "payload_bin.bin":   (300_000, 42, b""),
    "payload_mast.bin":  (40_000,  43, b""),
    "payload_stored.gz": (50_000,  44, b"\x1f\x8b"),
    # Sized to sit well inside cover_odd_domain.png's ~2230-byte carrier
    # envelope while still spanning ~3000 nibble groups, so the odd-domain
    # round trip drives the permutation across a payload rather than only
    # across the 576-slot header.
    "payload_odd.bin":   (1_500, 45, b""),
}
for name, (size, seed, signature) in specs.items():
    p = root / name
    rng = random.Random(seed)
    data = bytes(rng.randrange(256) for _ in range(size))
    data = signature + data[len(signature):]
    if p.exists() and p.read_bytes() == data:
        continue
    p.write_bytes(data)
PY

# --- Carrier-domain parity check ------------------------------------------
# The cover comment above states which fixture covers which Feistel-half
# geometry. Verify it rather than trust it: these dimensions are load-bearing.
DATA="$DATA" python3 - <<'PARITY'
import os, struct, sys
from pathlib import Path

covers = Path(os.environ["DATA"]) / "covers"
expected = {"cover.png": "even", "cover_odd_domain.png": "odd"}
wrong = []
for name, want in sorted(expected.items()):
    width, height = struct.unpack(">II", (covers / name).read_bytes()[16:24])
    samples = width * height * 3
    bits = (samples - 1).bit_length()
    got = "even" if bits % 2 == 0 else "odd"
    if got != want:
        wrong.append(name)
    print(f"  {name}: {width}x{height}, {samples} samples, "
          f"{bits}-bit {got} carrier domain "
          f"({'ok' if got == want else 'WRONG, wanted ' + want})")
if wrong:
    print("Cover dimensions no longer provide both carrier-domain parities: "
          + ", ".join(wrong), file=sys.stderr)
    sys.exit(1)
PARITY

echo "Testdata ready under: $DATA"
