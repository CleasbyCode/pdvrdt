#!/bin/bash
# Focused PNG optimization regressions: 16-bit fidelity, APNG rejection, and
# color-profile preservation and palette validation in both concealment modes.
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$TESTS/.." && pwd)"
BIN="${PDVRDT_BIN:-$ROOT/pdvrdt}"

usage() {
    cat <<'EOF'
Usage: tests/run_image_regression_tests.sh [options]

Options:
  --no-build    Accepted for symmetry with the other suites; this one never
                builds, so it is a no-op.
  --bin <path>  Use an explicit binary path.
  -h, --help    Show this help.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-build) shift;;
        --bin)
            if [[ $# -lt 2 ]]; then
                echo "Option --bin requires a path." >&2
                exit 2
            fi
            if [[ "$2" == -* ]]; then
                echo "Option --bin requires a non-option path." >&2
                exit 2
            fi
            BIN="$2"
            shift 2
            ;;
        --bin=*)
            BIN="${1#--bin=}"
            if [[ -z "$BIN" ]]; then
                echo "Option --bin requires a path." >&2
                exit 2
            fi
            shift
            ;;
        -h|--help) usage; exit 0;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "$BIN" != /* ]]; then
    BIN="$(pwd -P)/${BIN#./}"
fi
if [[ ! -x "$BIN" ]]; then
    echo "Binary not found or not executable: $BIN" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

BIN="$BIN" WORK="$WORK" python3 - <<'PY'
import binascii
import os
import struct
import subprocess
import zlib
from pathlib import Path

SIG = b"\x89PNG\r\n\x1a\n"
BIN = Path(os.environ["BIN"])
WORK = Path(os.environ["WORK"])


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", binascii.crc32(kind + data) & 0xFFFFFFFF)


def make_png(path, color_type, bit_depth, rows, metadata=(), level=9):
    ihdr = struct.pack(">IIBBBBB", 68, 68, bit_depth, color_type, 0, 0, 0)
    data = SIG + chunk(b"IHDR", ihdr)
    for kind, body in metadata:
        data += chunk(kind, body)
    data += chunk(b"IDAT", zlib.compress(b"".join(b"\0" + row for row in rows), level))
    data += chunk(b"IEND", b"")
    path.write_bytes(data)


def parse_png(path):
    data = path.read_bytes()
    if not data.startswith(SIG):
        raise AssertionError(f"{path}: bad PNG signature")
    chunks = []
    pos = len(SIG)
    while pos < len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        stored_crc = struct.unpack_from(">I", data, pos + 8 + length)[0]
        if stored_crc != binascii.crc32(kind + body) & 0xFFFFFFFF:
            raise AssertionError(f"{path}: bad {kind!r} CRC")
        chunks.append((kind, body))
        pos += length + 12
        if kind == b"IEND":
            break
    return chunks


def conceal(case_name, cover, *options):
    case_dir = WORK / case_name
    case_dir.mkdir()
    result = subprocess.run(
        [str(BIN), "conceal", *options, str(cover), str(WORK / "p.txt")],
        cwd=case_dir,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(f"{case_name}: conceal failed\n{result.stdout}")
    outputs = list(case_dir.glob("prdt_*.png"))
    if len(outputs) != 1:
        raise AssertionError(f"{case_name}: expected one output, found {len(outputs)}\n{result.stdout}")
    return outputs[0]


WORK.joinpath("p.txt").write_text("image regression payload\n", encoding="ascii")

# Two distinct 16-bit samples deliberately have the same high bytes. The old
# RGBA8 statistics path collapsed these to one palette entry.
rows16 = []
for y in range(68):
    row = bytearray()
    for x in range(68):
        values = (0x1200, 0x3400, 0x5600) if (x + y) % 2 == 0 else (0x12FF, 0x34FF, 0x56FF)
        row += struct.pack(">HHH", *values)
    rows16.append(bytes(row))
rgb16 = WORK / "rgb16.png"
make_png(rgb16, 2, 16, rows16)
rgb16_out = conceal("rgb16", rgb16)
source_chunks = parse_png(rgb16)
output_chunks = parse_png(rgb16_out)
if output_chunks[0][1][8:10] != bytes((16, 2)):
    raise AssertionError("rgb16: IHDR was quantized instead of remaining RGB16")
if next(body for kind, body in output_chunks if kind == b"IDAT") != next(body for kind, body in source_chunks if kind == b"IDAT"):
    raise AssertionError("rgb16: original pixel IDAT changed")
print("[PASS] RGB16 pixels and IDAT remain unchanged")

# Canonical sRGB companion values plus sBIT must survive an RGB8-to-palette
# rewrite and remain before PLTE.
chrm = struct.pack(">8I", 31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000)
rgb_metadata = ((b"cHRM", chrm), (b"gAMA", struct.pack(">I", 45455)), (b"sRGB", b"\0"), (b"sBIT", b"\x08\x08\x08"))
rows8 = []
for y in range(68):
    rows8.append(b"".join((b"\x11\x22\x33" if (x + y) % 2 == 0 else b"\xaa\xbb\xcc") for x in range(68)))
rgb8 = WORK / "rgb8_metadata.png"
make_png(rgb8, 2, 8, rows8, rgb_metadata, level=0)
rgb8_out = conceal("rgb8_metadata", rgb8)
rgb8_chunks = parse_png(rgb8_out)
if rgb8_chunks[0][1][8:10] != bytes((8, 3)):
    raise AssertionError("rgb8_metadata: expected palette optimization")
for expected_kind, expected_body in rgb_metadata:
    matches = [(i, body) for i, (kind, body) in enumerate(rgb8_chunks) if kind == expected_kind]
    if len(matches) != 1 or matches[0][1] != expected_body:
        raise AssertionError(f"rgb8_metadata: {expected_kind.decode()} was not preserved exactly once")
    if matches[0][0] > next(i for i, (kind, _) in enumerate(rgb8_chunks) if kind == b"PLTE"):
        raise AssertionError(f"rgb8_metadata: {expected_kind.decode()} is after PLTE")
print("[PASS] cHRM/gAMA/sRGB/sBIT survive palette optimization in valid order")

# Metadata that can coexist with Mastodon's payload iCCP remains present.
rgb_chrm_gama = WORK / "rgb8_chrm_gama.png"
chrm_gama = rgb_metadata[:2]
make_png(rgb_chrm_gama, 2, 8, rows8, chrm_gama)
mastodon_metadata_out = conceal("mastodon_chrm_gama", rgb_chrm_gama, "-m")
mastodon_metadata_chunks = parse_png(mastodon_metadata_out)
for expected_kind, expected_body in chrm_gama:
    if sum(kind == expected_kind and body == expected_body for kind, body in mastodon_metadata_chunks) != 1:
        raise AssertionError(f"mastodon_chrm_gama: {expected_kind.decode()} was not preserved")
if sum(kind == b"iCCP" for kind, _ in mastodon_metadata_chunks) != 1:
    raise AssertionError("mastodon_chrm_gama: expected exactly one payload iCCP")
print("[PASS] cHRM/gAMA metadata survive Mastodon embedding")

# A small RGB ICC header is sufficient for LodePNG's metadata pass-through.
icc = bytearray(128)
icc[0:4] = struct.pack(">I", len(icc))
icc[12:16] = b"mntr"
icc[16:20] = b"RGB "
icc[20:24] = b"XYZ "
icc[36:40] = b"acsp"
iccp_body = b"profile\0\0" + zlib.compress(bytes(icc), 9)
rgb_iccp = WORK / "rgb8_iccp.png"
make_png(rgb_iccp, 2, 8, rows8, ((b"iCCP", iccp_body),), level=0)
iccp_out = conceal("rgb8_iccp", rgb_iccp)
iccp_chunks = parse_png(iccp_out)
if iccp_chunks[0][1][8:10] != bytes((8, 3)):
    raise AssertionError("rgb8_iccp: expected palette optimization")
iccp_matches = [(i, body) for i, (kind, body) in enumerate(iccp_chunks) if kind == b"iCCP"]
if len(iccp_matches) != 1 or iccp_matches[0][1] != iccp_body:
    raise AssertionError("rgb8_iccp: iCCP was not preserved exactly")
if iccp_matches[0][0] > next(i for i, (kind, _) in enumerate(iccp_chunks) if kind == b"PLTE"):
    raise AssertionError("rgb8_iccp: iCCP is after PLTE")
print("[PASS] iCCP survives palette optimization in valid order")

# Mastodon stores its payload in the one iCCP slot permitted by PNG. Existing
# iCCP/sRGB declarations are accepted and replaced, while compatible metadata
# and the smaller low-colour truecolor-to-palette conversion remain intact.
for label, cover in (("srgb", rgb8), ("iccp", rgb_iccp)):
    output = conceal(f"mastodon_profile_replace_{label}", cover, "-m")
    output_chunks = parse_png(output)
    if output_chunks[0][1][8:10] != bytes((8, 3)):
        raise AssertionError(f"mastodon_profile_replace_{label}: expected palette optimization")
    payload_iccp = [body for kind, body in output_chunks if kind == b"iCCP"]
    if len(payload_iccp) != 1 or not payload_iccp[0].startswith(b"icc\0\0"):
        raise AssertionError(f"mastodon_profile_replace_{label}: expected exactly one payload iCCP")
    if any(kind == b"sRGB" for kind, _ in output_chunks):
        raise AssertionError(f"mastodon_profile_replace_{label}: conflicting sRGB was retained")
    if label == "srgb":
        for expected_kind, expected_body in (rgb_metadata[0], rgb_metadata[1], rgb_metadata[3]):
            if sum(kind == expected_kind and body == expected_body for kind, body in output_chunks) != 1:
                raise AssertionError(
                    f"mastodon_profile_replace_srgb: compatible {expected_kind.decode()} metadata was not preserved")
print("[PASS] Mastodon replaces iCCP/sRGB declarations without blocking palette optimization")

# An iCCP that carries an older pdvrdt Mastodon payload is not color metadata
# and must not leak into a newly concealed image.
mastodon_seed = conceal("mastodon_seed", rgb16, "-m")
reconcealed = conceal("reconcealed_mastodon_seed", mastodon_seed)
if any(kind == b"iCCP" for kind, _ in parse_png(reconcealed)):
    raise AssertionError("reconcealed_mastodon_seed: stale pdvrdt iCCP payload was retained")
print("[PASS] stale pdvrdt Mastodon iCCP payload is removed from reused covers")

# RGBA sBIT has four fields while palette sBIT has only three. Exercise the
# PNG-32-to-PNG-8 conversion, preserve the RGB significance fields, and let tRNS
# carry the palette alpha values.
rows_rgba = []
for y in range(68):
    rows_rgba.append(b"".join((b"\x11\x22\x33\x80" if (x + y) % 2 == 0 else b"\xaa\xbb\xcc\xff") for x in range(68)))
rgba_sbit = WORK / "rgba_sbit.png"
make_png(rgba_sbit, 6, 8, rows_rgba, ((b"sRGB", b"\0"), (b"sBIT", b"\x08\x08\x08\x08")), level=0)
rgba_out = conceal("rgba_sbit", rgba_sbit)
rgba_chunks = parse_png(rgba_out)
if rgba_chunks[0][1][8:10] != bytes((8, 3)):
    raise AssertionError("rgba_sbit: expected PNG-32 to PNG-8 palette conversion")
if sum(kind == b"sBIT" and body == b"\x08\x08\x08" for kind, body in rgba_chunks) != 1:
    raise AssertionError("rgba_sbit: palette-compatible RGB sBIT fields were not preserved")
trns = [body for kind, body in rgba_chunks if kind == b"tRNS"]
if len(trns) != 1 or b"\x80" not in trns[0]:
    raise AssertionError("rgba_sbit: palette transparency was not preserved in tRNS")
print("[PASS] low-colour PNG-32 with sBIT converts to valid PNG-8 with transparency")


def decode_rgba(chunks):
    """Pixels of a non-interlaced 8-bit RGB, RGBA or palette PNG, as RGBA."""
    body = dict(reversed(chunks))
    width, height = struct.unpack(">II", body[b"IHDR"][:8])
    color_type = body[b"IHDR"][9]
    bpp = {2: 3, 3: 1, 6: 4}[color_type]
    # A default-mode payload chunk follows the image's own zlib stream.
    raw = zlib.decompressobj().decompress(b"".join(data for kind, data in chunks if kind == b"IDAT"))
    pixels, prev = [], bytes(width * bpp)
    for y in range(height):
        row = bytearray(raw[y * (width * bpp + 1) + 1:(y + 1) * (width * bpp + 1)])
        kind = raw[y * (width * bpp + 1)]
        for i in range(len(row)):
            a, b, c = (row[i - bpp] if i >= bpp else 0), prev[i], (prev[i - bpp] if i >= bpp else 0)
            p = a + b - c
            row[i] = (row[i] + (0, a, b, (a + b) // 2,
                min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c), 2, c))[2])[kind]) & 255
        prev = bytes(row)
        pixels += [prev[i:i + bpp] for i in range(0, len(prev), bpp)]
    trns = body.get(b"tRNS", b"")
    if color_type == 3:
        alpha = trns + b"\xff" * 256
        return [body[b"PLTE"][p[0] * 3:p[0] * 3 + 3] + alpha[p[0]:p[0] + 1] for p in pixels]
    if color_type == 2:
        key = trns[1::2]
        return [p + (b"\0" if p == key else b"\xff") for p in pixels]
    return pixels


# Exactly 256 colours still fit a palette, 257 do not; alpha counts as part of
# the colour, and an RGB cover's tRNS colour must end up transparent.
def spread(i):
    return bytes(((i * 7) & 255, (i * 31 >> 3) & 255, (i ^ i >> 8) & 255))


for label, color_type, count, transparent in (
        ("rgb_256", 2, 256, False), ("rgb_257", 2, 257, False), ("rgb_1", 2, 1, False),
        ("rgb_trns", 2, 200, True), ("rgb_trns_257", 2, 257, True),
        ("rgba_256", 6, 256, False), ("rgba_257", 6, 257, False)):
    cover = WORK / f"palette_{label}.png"
    side = 68  # what make_png() writes
    colours = [spread(i) + (bytes((255 - i // 4,)) if color_type == 6 else b"") for i in range(count)]
    if len(set(colours)) != count:
        raise AssertionError(f"palette_{label}: the fixture's colours are not distinct")
    # Runs of one colour as well as changes; the last colour appears last.
    order = [min(i // 3 * 5 % (count + 40), count - 1) for i in range(side * side - 300)] + \
            [i * count // 300 for i in range(300)]
    rows = [b"".join(colours[c] for c in order[y * side:(y + 1) * side]) for y in range(side)]
    extra = ((b"tRNS", b"".join(bytes((0, v)) for v in colours[0])),) if transparent else ()
    # Leave room for a palette to win even with the full 256-entry PLTE.
    make_png(cover, color_type, 8, rows, extra, level=0)
    output = parse_png(conceal(f"palette_{label}", cover))
    if (dict(output)[b"IHDR"][9] == 3) != (count <= 256):
        raise AssertionError(f"palette_{label}: wrong choice of output colour type")
    if label == "rgb_256":
        compact = WORK / "rgb_compact.png"
        make_png(compact, color_type, 8, rows, extra)
        compact_output = parse_png(conceal("rgb_compact", compact))
        if dict(compact_output)[b"IHDR"][9] != 2 or decode_rgba(compact_output) != decode_rgba(parse_png(compact)):
            raise AssertionError("a larger palette replaced the compact original")
    if decode_rgba(output) != decode_rgba(parse_png(cover)):
        raise AssertionError(f"palette_{label}: pixels changed")
print("[PASS] palette selection preserves pixels and keeps smaller RGB encodings")

rgba_mastodon_out = conceal("mastodon_rgba_srgb_sbit", rgba_sbit, "-m")
rgba_mastodon_chunks = parse_png(rgba_mastodon_out)
if rgba_mastodon_chunks[0][1][8:10] != bytes((8, 3)):
    raise AssertionError("mastodon_rgba_srgb_sbit: expected PNG-32 to PNG-8 palette conversion")
if any(kind == b"sRGB" for kind, _ in rgba_mastodon_chunks):
    raise AssertionError("mastodon_rgba_srgb_sbit: conflicting sRGB was retained")
if sum(kind == b"iCCP" and body.startswith(b"icc\0\0") for kind, body in rgba_mastodon_chunks) != 1:
    raise AssertionError("mastodon_rgba_srgb_sbit: expected exactly one payload iCCP")
if sum(kind == b"sBIT" and body == b"\x08\x08\x08" for kind, body in rgba_mastodon_chunks) != 1:
    raise AssertionError("mastodon_rgba_srgb_sbit: compatible sBIT fields were not preserved")
if not any(kind == b"tRNS" and b"\x80" in body for kind, body in rgba_mastodon_chunks):
    raise AssertionError("mastodon_rgba_srgb_sbit: palette transparency was not preserved")
print("[PASS] Mastodon accepts an sRGB PNG-32 and preserves its PNG-8 conversion")

# Build indexed samples independently of the decoder, including packed rows.
# Every fixture has valid chunk CRCs so malformed PLTE sizes reach that check.
def indexed_png(path, bit_depth, palette):
    entries = max(1, len(palette) // 3)
    rows = []
    for y in range(68):
        row = bytearray((68 * bit_depth + 7) // 8)
        for x in range(68):
            index = (x + y) % min(entries, 1 << bit_depth)
            bit = x * bit_depth
            row[bit // 8] |= index << (8 - bit_depth - bit % 8)
        rows.append(bytes(row))
    make_png(path, 3, bit_depth, rows, ((b"PLTE", palette),))


def reject_plte(case_name, cover, *command):
    case_dir = WORK / case_name
    case_dir.mkdir()
    result = subprocess.run(
        [str(BIN), *command, str(cover), *([str(WORK / "p.txt")] if command[0] == "conceal" else [])],
        cwd=case_dir,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode == 0 or "invalid PLTE size" not in result.stdout:
        raise AssertionError(f"{case_name}: expected explicit PLTE rejection\n{result.stdout}")
    if list(case_dir.iterdir()):
        raise AssertionError(f"{case_name}: rejection left output files")


for length in (0, 1, 2, 4, 5, 767, 769, 770, 771):
    cover = WORK / f"invalid_plte_{length}.png"
    indexed_png(cover, 8, bytes(length))
    for mode, options in (("default", ()), ("mastodon", ("-m",))):
        reject_plte(f"invalid_plte_{length}_{mode}", cover, "conceal", *options)
print("[PASS] invalid PLTE byte lengths are rejected without output in both concealment modes")

for bit_depth in (1, 2, 4):
    cover = WORK / f"excess_plte_depth_{bit_depth}.png"
    indexed_png(cover, bit_depth, bytes(3 * ((1 << bit_depth) + 1)))
    for mode, options in (("default", ()), ("mastodon", ("-m",))):
        reject_plte(f"excess_plte_depth_{bit_depth}_{mode}", cover, "conceal", *options)
print("[PASS] indexed PLTE entries cannot exceed their bit-depth capacity")

bad_palette = WORK / "invalid_plte_4.png"
reject_plte("invalid_plte_capsize", bad_palette, "capsize")
reject_plte("invalid_plte_reddit", bad_palette, "conceal", "-r")
print("[PASS] capacity inspection and Reddit concealment reject malformed PLTE")

for bit_depth, entries in ((1, 1), (1, 2), (2, 4), (4, 16), (8, 256)):
    palette = b"".join(bytes((i, 255 - i, i ^ 0x55)) for i in range(entries))
    cover = WORK / f"valid_plte_{bit_depth}_{entries}.png"
    indexed_png(cover, bit_depth, palette)
    source_chunks = parse_png(cover)
    source_idat = next(body for kind, body in source_chunks if kind == b"IDAT")
    for mode, options in (("default", ()), ("mastodon", ("-m",))):
        label = f"valid_plte_{bit_depth}_{entries}_{mode}"
        output_chunks = parse_png(conceal(label, cover, *options))
        if output_chunks[0][1][8:10] != bytes((bit_depth, 3)):
            raise AssertionError(f"{label}: original indexed format changed")
        if [body for kind, body in output_chunks if kind == b"PLTE"] != [palette]:
            raise AssertionError(f"{label}: original PLTE changed")
        if next(body for kind, body in output_chunks if kind == b"IDAT") != source_idat:
            raise AssertionError(f"{label}: original pixel IDAT changed")
print("[PASS] valid 1/2/4/8-bit indexed PLTE and pixel IDAT survive both concealment modes")

# Truecolor PNGs may carry a suggested palette; PLTE validation must continue
# to permit these and preserve the exact-copy path for 16-bit pixels.
suggested_palette = b"".join(bytes((i, 255 - i, i ^ 0x55)) for i in range(256))
rgb16_palette = WORK / "rgb16_suggested_palette.png"
make_png(rgb16_palette, 2, 16, rows16, ((b"PLTE", suggested_palette),))
source_idat = next(body for kind, body in parse_png(rgb16_palette) if kind == b"IDAT")
for mode, options in (("default", ()), ("mastodon", ("-m",))):
    label = f"rgb16_suggested_palette_{mode}"
    output_chunks = parse_png(conceal(label, rgb16_palette, *options))
    if output_chunks[0][1][8:10] != bytes((16, 2)):
        raise AssertionError(f"{label}: original RGB16 format changed")
    if next(body for kind, body in output_chunks if kind == b"IDAT") != source_idat:
        raise AssertionError(f"{label}: original pixel IDAT changed")
print("[PASS] valid RGB16 suggested palettes are accepted with unchanged pixel IDAT")

# Any APNG control/data chunk is rejected before an output file is created.
base = rgb8.read_bytes()
ihdr_end = len(SIG) + 12 + 13
apng_chunks = (
    (b"acTL", struct.pack(">II", 1, 0)),
    (b"fcTL", bytes(26)),
    (b"fdAT", bytes(4)),
)
for apng_kind, apng_body in apng_chunks:
    label = apng_kind.decode("ascii")
    apng = WORK / f"animated_{label}.png"
    apng.write_bytes(base[:ihdr_end] + chunk(apng_kind, apng_body) + base[ihdr_end:])
    case_dir = WORK / f"apng_{label}"
    case_dir.mkdir()
    result = subprocess.run(
        [str(BIN), "conceal", str(apng), str(WORK / "p.txt")],
        cwd=case_dir,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode == 0 or "APNG covers are not supported" not in result.stdout:
        raise AssertionError(f"apng_{label}: expected explicit rejection\n{result.stdout}")
    if list(case_dir.glob("prdt_*.png")):
        raise AssertionError(f"apng_{label}: rejection left an output image")
print("[PASS] acTL/fcTL/fdAT APNG covers are rejected explicitly")

# Unused upper bits in greyscale tRNS keys are masked to the source bit depth
# per the PNG specification; Mastodon's greyscale-to-truecolor conversion must
# emit the scaled in-range RGB key rather than an out-of-range (>255) or
# 16-bit-wrapped value.
grey1_rows = [b"\xff" * ((68 + 7) // 8) for _ in range(68)]
for key_val, expected_rgb_sample in ((2, 0), (65279, 255)):
    cover = WORK / f"grey1_masked_trns_{key_val}.png"
    make_png(cover, 0, 1, grey1_rows, ((b"tRNS", struct.pack(">H", key_val)),))
    out_chunks = parse_png(conceal(f"grey1_masked_trns_{key_val}", cover, "-m"))
    if out_chunks[0][1][8:10] != bytes((8, 2)):
        raise AssertionError(f"grey1_masked_trns_{key_val}: expected 8-bit RGB output")
    trns = [body for kind, body in out_chunks if kind == b"tRNS"]
    expected_trns = struct.pack(">HHH", expected_rgb_sample, expected_rgb_sample, expected_rgb_sample)
    if trns != [expected_trns]:
        raise AssertionError(
            f"grey1_masked_trns_{key_val}: expected masked tRNS {expected_trns!r}, got {trns!r}")
print("[PASS] greyscale tRNS keys mask unused upper bits during Mastodon conversion")


def reject_cover(case_name, cover, expected_text, *options):
    case_dir = WORK / case_name
    case_dir.mkdir()
    result = subprocess.run(
        [str(BIN), "conceal", *options, str(cover), str(WORK / "p.txt")],
        cwd=case_dir,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode == 0 or expected_text not in result.stdout:
        raise AssertionError(f"{case_name}: expected {expected_text!r}\n{result.stdout}")
    if list(case_dir.iterdir()):
        raise AssertionError(f"{case_name}: rejection left output files")


# Duplicate PLTE / tRNS, tRNS before PLTE on indexed covers, and PLTE on
# greyscale covers must be rejected instead of copied into invalid outputs.
valid_pal = bytes([10, 20, 30, 40, 50, 60])
idx_rows = [b"\x00\x01" * 34 for _ in range(68)]
dup_plte = WORK / "dup_plte.png"
make_png(dup_plte, 3, 8, idx_rows, ((b"PLTE", valid_pal), (b"PLTE", valid_pal)))
reject_cover("dup_plte", dup_plte, "Duplicate PLTE")

dup_trns = WORK / "dup_trns.png"
make_png(dup_trns, 3, 8, idx_rows, ((b"PLTE", valid_pal), (b"tRNS", b"\x80"), (b"tRNS", b"\x40")))
reject_cover("dup_trns", dup_trns, "Duplicate tRNS")

early_trns = WORK / "early_trns.png"
make_png(early_trns, 3, 8, idx_rows, ((b"tRNS", b""), (b"PLTE", valid_pal)))
reject_cover("early_trns", early_trns, "tRNS chunk must appear after PLTE")

grey_plte = WORK / "grey_plte.png"
make_png(grey_plte, 0, 8, [bytes(68) for _ in range(68)], ((b"PLTE", valid_pal),))
reject_cover("grey_plte", grey_plte, "PLTE chunk is not allowed for grayscale")
print("[PASS] duplicate PLTE/tRNS, early tRNS, and greyscale PLTE covers are rejected")

# Zero gAMA, invalid iCCP profile names, and corrupt iCCP zlib bodies must be
# rejected rather than copied verbatim into output PNGs.
zero_gama = WORK / "zero_gama.png"
make_png(zero_gama, 2, 8, rows8, ((b"gAMA", struct.pack(">I", 0)),))
reject_cover("zero_gama", zero_gama, "gAMA value must be non-zero")

for label, iccp_data, expected in (
    ("ctrl_name", b"\x01bad\0\0" + zlib.compress(bytes(128)), "invalid characters or spacing"),
    ("leading_space", b" bad\0\0" + zlib.compress(bytes(128)), "invalid characters or spacing"),
    ("double_space", b"a  b\0\0" + zlib.compress(bytes(128)), "invalid characters or spacing"),
    ("bad_zlib", b"profile\0\0\xde\xad\xbe\xef", "not a valid zlib stream"),
):
    bad = WORK / f"iccp_{label}.png"
    make_png(bad, 2, 8, rows8, ((b"iCCP", iccp_data),))
    reject_cover(f"iccp_{label}", bad, expected)
print("[PASS] zero gAMA and malformed iCCP profile names/streams are rejected")

# Illegal chunk type names (non-ASCII bytes or reserved 3rd-byte bit set) must
# be rejected rather than silently accepted by the fast PNG decode path.
for label, bad_type in (("non_ascii", b"\x20\x00\x00\x00"), ("reserved_bit", b"tExt")):
    bad = WORK / f"bad_chunk_{label}.png"
    make_png(bad, 2, 8, rows8, ((bad_type, b"junk"),))
    reject_cover(f"bad_chunk_{label}", bad, "PNG")
print("[PASS] illegal chunk type names and reserved-bit chunks are rejected")

# A highly-compressible PNG whose scanlines exceed 256 KiB followed by a stray
# trailing IDAT chunk must drain inflate cleanly across the chunk boundary and
# strip the trailing junk.
big_side = 350  # 350 * (1 + 350 * 3) = 367,850 bytes > 256 KiB scratch buffer
big_ihdr = struct.pack(">IIBBBBB", big_side, big_side, 8, 2, 0, 0, 0)
big_stream = zlib.compress(bytes((big_side * 3 + 1) * big_side), 9)
big_stray = WORK / "big_stray_idat.png"
big_stray.write_bytes(
    SIG
    + chunk(b"IHDR", big_ihdr)
    + chunk(b"IDAT", big_stream)
    + chunk(b"IDAT", b"stray-trailing-bytes")
    + chunk(b"IEND", b"")
)
conceal("big_stray_idat", big_stray)
print("[PASS] >256 KiB scanline stream with stray trailing IDAT drains and strips cleanly")

# Opaque RGBA16 covers with a valid suggested PLTE must decode cleanly in
# capsize and conceal -r, while partially transparent RGBA16 covers with a
# suggested PLTE must still be rejected.
for alpha_val, should_pass, tag in ((0xFFFF, True, "opaque"), (0xFFFE, False, "trans")):
    rows_rgba16 = [
        b"".join(struct.pack(">HHHH", 0x1200, 0x3400, 0x5600, alpha_val) for _ in range(68))
        for _ in range(68)
    ]
    cover = WORK / f"rgba16_plte_{tag}.png"
    make_png(cover, 6, 16, rows_rgba16, ((b"PLTE", suggested_palette),))
    cap_res = subprocess.run(
        [str(BIN), "capsize", str(cover)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if should_pass:
        if cap_res.returncode != 0:
            raise AssertionError(f"rgba16_plte_{tag}: capsize failed\n{cap_res.stdout}")
        conceal(f"rgba16_plte_{tag}_reddit", cover, "-r")
    else:
        if cap_res.returncode == 0 or "contains transparency" not in cap_res.stdout:
            raise AssertionError(f"rgba16_plte_{tag}: capsize did not reject partial alpha\n{cap_res.stdout}")
        reject_cover(f"rgba16_plte_{tag}_reddit", cover, "contains transparency", "-r")
print("[PASS] RGBA16 with suggested PLTE succeeds when opaque and rejects partial alpha")

# RGB8 tRNS samples with non-zero unused upper bits must be masked to 8 bits
# so transparent covers cannot slip past Reddit's opacity check.
trns_upper_rows = [b"\x34\x56\x78" * 68 for _ in range(68)]
trns_upper_cover = WORK / "rgb8_trns_upper_bits.png"
make_png(trns_upper_cover, 2, 8, trns_upper_rows, ((b"tRNS", struct.pack(">HHH", 0x0134, 0x0056, 0xFF78)),))
cap_trns = subprocess.run(
    [str(BIN), "capsize", str(trns_upper_cover)],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if cap_trns.returncode == 0 or "contains transparency" not in cap_trns.stdout:
    raise AssertionError(f"rgb8_trns_upper_bits: capsize failed to reject masked tRNS match\n{cap_trns.stdout}")
reject_cover("rgb8_trns_upper_bits_reddit", trns_upper_cover, "contains transparency", "-r")
print("[PASS] RGB8 tRNS keys mask unused upper bits in Reddit opacity checks")

# Non-consecutive IDAT chunks separated by another chunk violate PNG chunk
# ordering and must be rejected consistently across capsize, conceal, and
# recover modes.
split_ihdr = struct.pack(">IIBBBBB", 68, 68, 8, 2, 0, 0, 0)
split_stream = zlib.compress(b"".join(b"\0" + row for row in rows8), 9)
mid = len(split_stream) // 2
non_consec = WORK / "non_consecutive_idat.png"
non_consec.write_bytes(
    SIG
    + chunk(b"IHDR", split_ihdr)
    + chunk(b"IDAT", split_stream[:mid])
    + chunk(b"tEXt", b"Comment\0split")
    + chunk(b"IDAT", split_stream[mid:])
    + chunk(b"IEND", b"")
)
cap_nc = subprocess.run(
    [str(BIN), "capsize", str(non_consec)],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if cap_nc.returncode == 0 or "IDAT chunks must be consecutive" not in cap_nc.stdout:
    raise AssertionError(f"non_consecutive_idat: capsize did not reject split IDATs\n{cap_nc.stdout}")
rec_nc = subprocess.run(
    [str(BIN), "recover", str(non_consec)],
    stdin=subprocess.DEVNULL,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if rec_nc.returncode == 0 or "IDAT chunks must be consecutive" not in rec_nc.stdout:
    raise AssertionError(f"non_consecutive_idat: recover did not reject split IDATs\n{rec_nc.stdout}")
reject_cover("non_consecutive_idat_default", non_consec, "IDAT chunks must be consecutive")
reject_cover("non_consecutive_idat_reddit", non_consec, "IDAT chunks must be consecutive", "-r")
print("[PASS] non-consecutive IDAT chunks are rejected consistently across capsize, conceal, and recover")

# When earlier IDAT(s) already contain a complete zlib stream, a stray IDAT
# appended past an intervening chunk (IDAT -> tEXt -> stray IDAT) must be
# stripped and accepted across capsize, conceal, and recover -- while a truly
# split stream that ALSO carries trailing junk must still be rejected.
stray_after_text = WORK / "stray_idat_after_text.png"
stray_after_text.write_bytes(
    SIG
    + chunk(b"IHDR", split_ihdr)
    + chunk(b"IDAT", split_stream)
    + chunk(b"tEXt", b"Comment\0between")
    + chunk(b"IDAT", b"stray-junk-after-text")
    + chunk(b"IEND", b"")
)
cap_sat = subprocess.run(
    [str(BIN), "capsize", str(stray_after_text)],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if cap_sat.returncode != 0:
    raise AssertionError(f"stray_idat_after_text: capsize failed\n{cap_sat.stdout}")
conceal("stray_idat_after_text_default", stray_after_text)
conceal("stray_idat_after_text_mastodon", stray_after_text, "-m")
reddit_case = WORK / "stray_idat_after_text_reddit"
reddit_case.mkdir()
reddit_res = subprocess.run(
    [str(BIN), "conceal", "-r", str(stray_after_text), str(WORK / "p.txt")],
    cwd=reddit_case,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if reddit_res.returncode != 0:
    raise AssertionError(f"stray_idat_after_text_reddit: conceal -r failed\n{reddit_res.stdout}")
import re
key_m = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", reddit_res.stdout)
reddit_outs = list(reddit_case.glob("prdt_*.png"))
if not key_m or len(reddit_outs) != 1:
    raise AssertionError(f"stray_idat_after_text_reddit: missing key or output\n{reddit_res.stdout}")
# Append tEXt + stray junk IDAT to the Reddit carrier and verify recover strips
# the stray IDAT and recovers the exact payload.
carrier_bytes = reddit_outs[0].read_bytes()
iend_chunk = chunk(b"IEND", b"")
if not carrier_bytes.endswith(iend_chunk):
    raise AssertionError("reddit carrier did not end with IEND")
carrier_stray = WORK / "reddit_carrier_stray_after_text.png"
carrier_stray.write_bytes(
    carrier_bytes[:-len(iend_chunk)]
    + chunk(b"tEXt", b"Comment\0between")
    + chunk(b"IDAT", b"stray-junk-after-text")
    + iend_chunk
)
rec_dir = WORK / "stray_idat_after_text_recover"
rec_dir.mkdir()
rec_sat = subprocess.run(
    [str(BIN), "recover", str(carrier_stray)],
    cwd=rec_dir,
    input=key_m.group(1) + "\n",
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if rec_sat.returncode != 0 or (rec_dir / "p.txt").read_bytes() != (WORK / "p.txt").read_bytes():
    raise AssertionError(f"stray_idat_after_text_recover: recover failed\n{rec_sat.stdout}")
# Truly split image data that also has trailing junk must still be rejected.
split_plus_junk = WORK / "split_plus_junk.png"
split_plus_junk.write_bytes(
    SIG
    + chunk(b"IHDR", split_ihdr)
    + chunk(b"IDAT", split_stream[:mid])
    + chunk(b"tEXt", b"Comment\0split")
    + chunk(b"IDAT", split_stream[mid:] + b"trailing-junk")
    + chunk(b"IEND", b"")
)
reject_cover("split_plus_junk_default", split_plus_junk, "IDAT chunks must be consecutive")
rec_spj = subprocess.run(
    [str(BIN), "recover", str(split_plus_junk)],
    stdin=subprocess.DEVNULL,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if rec_spj.returncode == 0 or "IDAT chunks must be consecutive" not in rec_spj.stdout:
    raise AssertionError(f"split_plus_junk: recover did not reject split IDAT+junk\n{rec_spj.stdout}")
print("[PASS] stray IDAT past tEXt is repaired across conceal/capsize/recover; split IDAT+junk stays rejected")

# End-to-end non-zero pixel check through Mastodon greyscale->truecolor for
# Paeth, Average, and Adam7-interlaced covers (catches silent pixel corruption).
def filter_row(cur, prev, bw, ftype):
    out = bytearray([ftype])
    for i, v in enumerate(cur):
        a = cur[i - bw] if i >= bw else 0
        b = prev[i]
        c = prev[i - bw] if i >= bw else 0
        if ftype == 0:
            pred = 0
        elif ftype == 1:
            pred = a
        elif ftype == 2:
            pred = b
        elif ftype == 3:
            pred = (a + b) >> 1
        else:
            p = a + b - c
            pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
            pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
        out.append((v - pred) & 0xFF)
    return bytes(out)

def encode_adam7_grey8(w, h, pixels_2d, ftype):
    ix, iy = (0, 4, 0, 2, 0, 1, 0), (0, 0, 4, 0, 2, 0, 1)
    dx, dy = (8, 8, 4, 4, 2, 2, 1), (8, 8, 8, 4, 4, 2, 2)
    raw = bytearray()
    for p in range(7):
        pw = (w + dx[p] - ix[p] - 1) // dx[p]
        ph = (h + dy[p] - iy[p] - 1) // dy[p]
        if not pw or not ph:
            continue
        prev = bytes(pw)
        for py in range(ph):
            row = bytes(pixels_2d[iy[p] + py * dy[p]][ix[p] + px * dx[p]] for px in range(pw))
            raw += filter_row(row, prev, 1, (py + p) % 5 if ftype < 0 else ftype)
            prev = row
    return bytes(raw)

g_grid = [[(x * 37 + y * 53 + 19) & 0xFF for x in range(68)] for y in range(68)]
expected_g_rgba = [bytes((g_grid[y][x], g_grid[y][x], g_grid[y][x], 255)) for y in range(68) for x in range(68)]
for label, interlace, ftype in (("grey8_avg", 0, 3), ("grey8_paeth", 0, 4), ("grey8_adam7_mixed", 1, -1)):
    cover = WORK / f"{label}.png"
    if interlace == 0:
        prev = bytes(68)
        scan = bytearray()
        for y in range(68):
            row = bytes(g_grid[y])
            scan += filter_row(row, prev, 1, ftype)
            prev = row
        raw_scan = bytes(scan)
    else:
        raw_scan = encode_adam7_grey8(68, 68, g_grid, ftype)
    ihdr_g = struct.pack(">IIBBBBB", 68, 68, 8, 0, 0, 0, interlace)
    cover.write_bytes(SIG + chunk(b"IHDR", ihdr_g) + chunk(b"IDAT", zlib.compress(raw_scan, 6)) + chunk(b"IEND", b""))
    out_chunks = parse_png(conceal(f"mastodon_{label}", cover, "-m"))
    if decode_rgba(out_chunks) != expected_g_rgba:
        raise AssertionError(f"mastodon_{label}: decoded non-zero pixels mismatched")
print("[PASS] Mastodon greyscale conversion preserves exact non-zero pixels for Average, Paeth, and Adam7")
PY
