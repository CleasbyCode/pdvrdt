#!/usr/bin/env bash
# Local and CI release check. Keep all variants on the same C++ fixtures.
set -euo pipefail
if (( $# > 1 )) || { (( $# == 1 )) && [[ "${1:-}" != --all ]]; }; then
    echo "Usage: bash tests/check_release.sh [--all]" >&2
    exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
export PDVRDT_BUILD_MODE=release
export PDVRDT_CPP_TESTS="$root/tests"
export PDVRDT_CPP_BIN="${PDVRDT_OUTPUT:-$root/pdvrdt}"
if [[ "$PDVRDT_CPP_BIN" != /* ]]; then
    PDVRDT_CPP_BIN="$root/$PDVRDT_CPP_BIN"
fi
export PDVRDT_WEB_ROOT="${PDVRDT_WEB_ROOT:-$root/../ypdv2_new_web}"
rust="${PDVRDT_RUST_ROOT:-$root/../pdvrdt-rust}"
if [[ "${1:-}" == --all ]]; then
    for script in "$PDVRDT_WEB_ROOT/tests/check_release.sh" "$rust/src/tests/check_release.sh"; do
        [[ -f "$script" ]] || { echo "Missing release script: $script" >&2; exit 1; }
    done
fi

bash tests/native_inventory.sh
PDVRDT_OUTPUT="$PDVRDT_CPP_BIN" bash compile_pdvrdt.sh
bash tests/verify_release.sh "$PDVRDT_CPP_BIN"

for suite in build_flag key_codec carrier_kdf png_decode_limit; do
    bash "tests/run_${suite}_tests.sh"
done
for suite in golden roundtrip safety_regression image_regression; do
    bash "tests/run_${suite}_tests.sh" --bin "$PDVRDT_CPP_BIN"
done
for suite in boundary terminal_regression recovery_path process_hardening degraded_system payload_privacy; do
    python3 "tests/run_${suite}_tests.py" --bin "$PDVRDT_CPP_BIN"
done

if [[ "${1:-}" == --all ]]; then
    bash "$PDVRDT_WEB_ROOT/tests/check_release.sh"
    bash "$rust/src/tests/check_release.sh"
fi
echo "Release checks passed."
