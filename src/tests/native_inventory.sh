#!/usr/bin/env bash
# Report development packages separately from the ELF dependencies.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
for package in libsodium zlib libdeflate; do
    version=$(pkg-config --modversion "$package")
    printf 'pkg-config %s %s\n' "$package" "$version"
done
version=$(awk -F '"' '/^const char\* LODEPNG_VERSION_STRING = / {print $2}' lodepng/lodepng.cpp)
[[ -n "$version" ]] || { echo "Missing LodePNG version" >&2; exit 1; }
echo "Vendored LodePNG $version"
sha256sum lodepng/lodepng.cpp lodepng/lodepng.h lodepng/lodepng_zlib_adapter.h
