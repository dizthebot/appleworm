#!/bin/bash
# The kernel stager must fall back to `ipsw extract --remote --kernel` (URL from
# `appleworm-mem variant-ipsw-url`) when no restore IPSW is staged locally, install every
# platform-valid board kernelcache where a local extraction would, and drop other-platform boards.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="$(pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp" "$REPO"/work/kernel-remote-test.*' EXIT

mkdir -p "$tmp/bin" "$tmp/home" "$tmp/kernel" "$tmp/repo/data/intel"
stagerdir="$tmp/repo"
mkdir -p "$stagerdir/scripts" "$stagerdir/work" "$stagerdir/logs"
cp scripts/variant-kernel-stage.sh scripts/dyld-cache-lib.sh scripts/bounded-command.sh \
   scripts/appleworm-mem-bin-lib.sh scripts/variant_stage_blocked_marker.py "$stagerdir/scripts/" 2>/dev/null || true
for f in scripts/*.sh; do [ -e "$stagerdir/$f" ] || cp "$f" "$stagerdir/scripts/"; done
cat > "$stagerdir/data/intel/macos_variant_targets.json" <<'JSON'
[{"version":"27.2","build":"26B123","title":"macOS 27.2","device":""},
 {"version":"27.3","build":"26C999","title":"macOS 27.3","device":""}]
JSON

# Stub CLI: 26B123 resolves, 26C999 is a typed miss.
cat > "$tmp/bin/appleworm-mem" <<'SH2'
#!/bin/bash
echo "mem $*" >> "$APPLEWORM_TEST_CALLS"
[ "$1" = "ignored-list" ] && exit 0
[ "$1" = "variant-ipsw-url" ] || exit 2
case "$*" in
*26B123*) echo "https://cdn.example/UniversalMac_27.2_26B123_Restore.ipsw"; exit 0 ;;
*) echo "variant-ipsw-url: reason=build-not-found" >&2; exit 3 ;;
esac
SH2
# Stub ipsw: --remote extract writes iPhone + two Mac boards.
cat > "$tmp/bin/ipsw" <<'SH2'
#!/bin/bash
echo "ipsw $*" >> "$APPLEWORM_TEST_CALLS"
case " $* " in *" --remote "*) ;; *) echo "non-remote ipsw call" >&2; exit 42 ;; esac
out=""; while [ "$#" -gt 0 ]; do [ "$1" = "--output" ] && { shift; out="$1"; }; shift || true; done
mkdir -p "$out/26B123__MacOS" "$out/26B123__iPhone"
printf k > "$out/26B123__iPhone/kernelcache.release.iPhone99"
printf k > "$out/26B123__MacOS/kernelcache.release.Mac14,5"
printf k > "$out/26B123__MacOS/kernelcache.release.VirtualMac2,1"
exit 0
SH2
cat > "$tmp/bin/file" <<'SH2'
#!/bin/bash
printf 'Mach-O 64-bit executable arm64\n'
SH2
chmod +x "$tmp/bin/"*
: > "$tmp/calls.log"

run_stager() {
  env HOME="$tmp/home" PATH="$tmp/bin:$PATH" \
    APPLEWORM_MEM="$tmp/bin/appleworm-mem" \
    APPLEWORM_MACOS_IPSW_ROOT="$tmp/home/none" \
    APPLEWORM_MACOS_KERNEL_ROOT="$tmp/kernel" \
    APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB=1 \
    APPLEWORM_KERNEL_EXTRACT_MIN_FREE_GB=1 \
    APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
    APPLEWORM_TEST_CALLS="$tmp/calls.log" \
    "$@" bash "$stagerdir/scripts/variant-kernel-stage.sh" --platform macos
}
rc=0
run_stager > "$tmp/out" 2>&1 || rc=$?
cat "$tmp/out" | tail -20 >&2

grep -q 'REMOTE_EXTRACT: macos 27.2 (26B123)' "$tmp/out"
grep -q 'DONE: staged macos kernelcache 27.2 (26B123) via remote restore IPSW' "$tmp/out"
grep -q 'MISSING: macos 27.3 (26C999) no staged IPSW' "$tmp/out"
grep -q 'reason=build-not-found' "$tmp/out"
grep -q 'ipsw extract --remote --kernel' "$tmp/calls.log"
# every macOS board kernelcache installed (Mac14,5 + VirtualMac2,1), no iPhone one
n="$(find "$tmp/kernel/26B123" -name 'kernelcache.release*' | wc -l | tr -d ' ')"
[ "$n" = 2 ] || { echo "expected 2 macOS kernelcaches, got $n" >&2; exit 1; }
find "$tmp/kernel/26B123" -name 'kernelcache.release*' | grep -q 'iPhone' && exit 1
# temp dir removed, pass did not abort on the miss
[ -z "$(ls -A "$stagerdir/work" | grep 'kernel-remote' || true)" ]
grep -q 'staged=1 missing=1 failed=0' "$tmp/out"
[ "$rc" = 0 ]

# kill switch: no remote call at all
: > "$tmp/calls.log"; rm -rf "$tmp/kernel"/*
run_stager APPLEWORM_KERNEL_REMOTE_EXTRACT=0 > "$tmp/out2" 2>&1 || true
! grep -q 'ipsw ' "$tmp/calls.log"
grep -q 'MISSING: macos 27.2 (26B123) no staged IPSW' "$tmp/out2"
echo OK
