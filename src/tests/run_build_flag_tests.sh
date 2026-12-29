#!/usr/bin/env bash
# The release builds must use the control-flow protection flag of the machine
# they are for: -fcf-protection on x86, -mbranch-protection on 64-bit ARM, and
# neither elsewhere (compilers reject the other's flag). Nothing is compiled:
# CMake only configures, and the web scripts run a stand-in compiler.
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$TESTS/.." && pwd)"
WEB="${PDVRDT_WEB_ROOT:-$ROOT/../ypdv2_new_web}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pdvrdt-build-flags.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
FAIL=0

# check <name> <machine> <file holding the compiler arguments>
check() {
    local expected found
    case "$2" in
        x86_64) expected="-fcf-protection=full" ;;
        aarch64) expected="-mbranch-protection=standard" ;;
        *) expected="" ;;
    esac
    found="$(grep -oE -- '-(fcf|mbranch)-protection=[a-z]+' "$3" | sort -u | tr '\n' ' ' || true)"
    if [[ "${found% }" == "$expected" ]] && grep -q -- '-fstack-protector-strong' "$3"; then
        echo "[PASS] $1 $2"
    else
        echo "[FAIL] $1 $2: expected '$expected', found '${found% }'" >&2
        FAIL=1
    fi
}

cat > "$WORK/fake-cxx" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == "-dumpmachine" ]]; then echo "$FAKE_MACHINE-linux-gnu"; exit 0; fi
printf '%s\n' "$@" > "$FAKE_LOG"
SH
chmod +x "$WORK/fake-cxx"

for machine in x86_64 aarch64 riscv64; do
    cmake -S "$ROOT" -B "$WORK/$machine" -DCMAKE_CXX_COMPILER="${CXX:-g++}" -DPDVRDT_ENABLE_LTO=OFF \
        -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR="$machine" > "$WORK/cmake.log" 2>&1 ||
        { cat "$WORK/cmake.log" >&2; exit 1; }
    check cmake "$machine" "$WORK/$machine/compile_commands.json"
    for script in compile_pdv_in.sh compile_pdv_out.sh; do
        [[ -f "$WEB/$script" ]] || continue
        FAKE_MACHINE="$machine" FAKE_LOG="$WORK/args" CXX="$WORK/fake-cxx" bash "$WEB/$script" > /dev/null
        check "$script" "$machine" "$WORK/args"
    done
done

# -Ofast enables non-IEEE fast-math optimizations and must be refused everywhere.
if cmake -S "$ROOT" -B "$WORK/ofast" -DCMAKE_CXX_COMPILER="${CXX:-g++}" -DPDVRDT_OPT_LEVEL=-Ofast \
        -DPDVRDT_ENABLE_LTO=OFF >/dev/null 2>&1; then
    echo "[FAIL] cmake accepted -Ofast" >&2
    FAIL=1
else
    echo "[PASS] cmake refuses -Ofast"
fi
for script in "$ROOT/compile_pdvrdt.sh" "$WEB/compile_pdv_in.sh" "$WEB/compile_pdv_out.sh"; do
    [[ -f "$script" ]] || continue
    if OPT_LEVEL=-Ofast CXX="$WORK/fake-cxx" bash "$script" >/dev/null 2>&1; then
        echo "[FAIL] $(basename "$script") accepted -Ofast" >&2
        FAIL=1
    else
        echo "[PASS] $(basename "$script") refuses -Ofast"
    fi
done
exit "$FAIL"
