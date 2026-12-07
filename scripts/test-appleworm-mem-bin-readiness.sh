#!/bin/bash
# Paired adversarial coverage for scripts/appleworm-mem-bin-lib.sh: the shared "is the CLI binary
# usable to exec" predicate that replaced hand-copied `[[ -x ... ]]` gates.
#
# RED #1: a zero-byte bin/appleworm-mem is NOT executable (exec fails ENOEXEC) even though `-x` is
# true, so the predicate must reject it. This is the 2026-10-27 crash-loop shape: an
# interrupted in-place `go build` left the file 0 bytes and the launcher proceeded.
# RED #2: a POISONED vnode passes -f/-x/-s (regular, non-empty, +x) but the kernel SIGKILLs the
# exec (AMFI `load code signature error 2`, rc 137) while `codesign -v` still PASSES. Stat-only
# readiness reported READY forever and the launcher never self-healed (2026-10-28: 31 .ips
# crashers in ~5 min). The predicate must therefore really EXEC the binary.
# Opposite edges: a real executable is ready; a missing file, a directory, and a non-executable
# file are all NOT ready.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok: $*"; }

. "$ROOT/scripts/appleworm-mem-bin-lib.sh"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-bin-ready.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# RED: 0-byte file is -x but not exec-usable.
: > "$tmp/zero"
chmod +x "$tmp/zero"
if [ ! -x "$tmp/zero" ]; then fail "precondition: a 0-byte chmod+x file should satisfy -x"; fi
if appleworm_mem_bin_ready "$tmp/zero"; then
  fail "RED: appleworm_mem_bin_ready accepted a 0-byte binary (the ENOEXEC crash-loop shape)"
else
  ok "RED: a 0-byte binary is rejected (-x alone is not enough)"
fi

# RED #2: poisoned vnode -- passes every stat check but dies on exec (AMFI SIGKILL).
printf '#!/bin/sh\nkill -9 $$\n' > "$tmp/poison"
chmod +x "$tmp/poison"
if [ ! -f "$tmp/poison" ] || [ ! -x "$tmp/poison" ] || [ ! -s "$tmp/poison" ]; then
  fail "precondition: the poison shim should be a regular, non-empty, +x file"
fi
if appleworm_mem_bin_ready "$tmp/poison"; then
  fail "RED: appleworm_mem_bin_ready accepted a poisoned vnode (stat passes, exec SIGKILLs)"
else
  ok "RED: a poisoned vnode is rejected (a real exec is required, not just stat)"
fi

# Real executable is ready (exit 0 and the usage path both count as exec-healthy).
printf '#!/bin/sh\nexit 0\n' > "$tmp/real"
chmod +x "$tmp/real"
appleworm_mem_bin_ready "$tmp/real" && ok "a real executable is ready" || fail "a real executable was rejected"
printf '#!/bin/sh\nexit 2\n' > "$tmp/usagerot"
chmod +x "$tmp/usagerot"
appleworm_mem_bin_ready "$tmp/usagerot" && ok "a healthy binary that exits 2 (usage path) is ready" || fail "a healthy exit-2 binary was rejected"
printf 'just text\n' > "$tmp/textfile"
chmod +x "$tmp/textfile"
appleworm_mem_bin_ready "$tmp/textfile" && fail "an ENOEXEC text file was accepted by the exec probe" || ok "an ENOEXEC text file is rejected (exec probe rc=127)"

# Missing / directory / non-executable are not ready.
appleworm_mem_bin_ready "$tmp/absent" && fail "a missing path was accepted" || ok "a missing path is rejected"
mkdir -p "$tmp/dir"
appleworm_mem_bin_ready "$tmp/dir" && fail "a directory was accepted" || ok "a directory is rejected"
printf 'x' > "$tmp/noexec"
appleworm_mem_bin_ready "$tmp/noexec" && fail "a non-executable file was accepted" || ok "a non-executable file is rejected"

# Empty argument is not ready.
appleworm_mem_bin_ready "" && fail "an empty argument was accepted" || ok "an empty argument is rejected"

# Call-site wiring: the launcher and the deploy must reach the shared predicate, not a
# hand-copied `-x` (the drift this lib exists to prevent).
grep -q 'appleworm-mem-bin-lib.sh' scripts/run-autonomous.sh || fail "run-autonomous.sh does not source appleworm-mem-bin-lib.sh"
grep -q 'appleworm_mem_bin_ready' scripts/run-autonomous.sh || fail "run-autonomous.sh does not use appleworm_mem_bin_ready"
# The self-heal must re-sign: a fresh rename is a new vnode, but an in-session poison is cleared
# by an ad-hoc re-sign -- without it the heal can reproduce the poisoned state it repairs.
grep -q 'codesign --force --sign - .*bin/appleworm-mem' scripts/run-autonomous.sh || fail "run-autonomous.sh self-heal does not re-sign bin/appleworm-mem (poisoned-vnode heal)"
# Every OTHER site that gates on the binary must reach the shared predicate, not a hand-copied
# `-x` -- a bare -x gate execs a poisoned-vnode binary instead of falling back / skipping.
for site in scripts/sync-submission-package.sh scripts/variant-autostage.sh scripts/variant-demand-stage.sh; do
  grep -q 'appleworm-mem-bin-lib.sh' "$site" || fail "$site does not source appleworm-mem-bin-lib.sh"
  grep -q 'appleworm_mem_bin_ready' "$site" || fail "$site does not use appleworm_mem_bin_ready"
done
# variant-autostage.sh used two hand-copied `-x` guards (issue+resolution); both must be migrated.
[ "$(grep -c 'appleworm_mem_bin_ready' scripts/variant-autostage.sh)" -ge 2 ] || fail "variant-autostage.sh still has a hand-copied -x guard left"
# deploy builds atomically: the -o target is NOT the live bin/appleworm-mem, and a mv installs it.
if grep -qE 'go build -o bin/appleworm-mem \./cmd/appleworm-mem' scripts/deploy-m2.sh; then
  fail "deploy-m2.sh still builds bin/appleworm-mem in place (truncates on interrupt); expected a temp target + mv"
else
  ok "deploy-m2.sh builds bin/appleworm-mem via a temp target (atomic install)"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "test-appleworm-mem-bin-readiness: FAIL" >&2
  exit 1
fi
echo "test-appleworm-mem-bin-readiness: PASS"
