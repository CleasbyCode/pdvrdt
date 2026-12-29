#!/usr/bin/env bash
# Check the linked Linux executables without running them.
set -euo pipefail
export LC_ALL=C
if (( $# == 0 )); then
    echo "Usage: bash verify_release.sh EXECUTABLE ..." >&2
    exit 2
fi

for binary in "$@"; do
    [[ -f "$binary" && -x "$binary" ]] || {
        echo "Missing release executable: $binary" >&2
        exit 1
    }
    echo "Checking $binary"
    readelf -W -h -l -d -- "$binary" | awk '
        $1 == "Type:" { dyn = ($2 == "DYN") }
        $1 == "GNU_STACK" { stacks++; rw = ($(NF-1) == "RW") }
        $1 == "GNU_RELRO" { relro = 1 }
        $2 == "(BIND_NOW)" { now = 1 }
        $2 == "(FLAGS)" || $2 == "(FLAGS_1)" {
            for (i = 3; i <= NF; i++) {
                if ($i == "BIND_NOW" || $i == "NOW") now = 1
                if ($i == "PIE") pie = 1
            }
        }
        $2 == "(NEEDED)" { print "  " $NF }
        function require_flag(ok, name) {
            if (!ok) { print "Missing release protection: " name > "/dev/stderr"; failed = 1 }
        }
        END {
            require_flag(dyn && pie, "PIE")
            require_flag(relro, "GNU_RELRO")
            require_flag(now, "immediate binding")
            require_flag(stacks == 1 && rw, "non-executable stack")
            exit (failed ? 1 : 0)
        }'
    sha256sum -- "$binary"
    echo "[PASS] PIE, RELRO, immediate binding and non-executable stack"
done
