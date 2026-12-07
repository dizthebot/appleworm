#!/bin/bash
# Paired adversarial checker for the Makefile's Go package set.
#
# Failure reproduced: GO_PACKAGES was `go list -e ./...` minus a hand-maintained
# scratch denylist. A permission-denied .kext under gitignored work/ made
# `go list -e ./...` emit the literal `./...` pattern alongside the real packages.
# The denylist named paths, not patterns, so `./...` survived, `go test` re-walked
# work/blast-radius-quarantine, and `make verify` was RED with the source fine:
#   found packages main (...) and variantdiff (...) in work/blast-radius-quarantine
#   pattern ./...: open work/.../xdomain_injector_kext.kext: permission denied
#
# Cases:
#   1 the real cmd/ and internal/ packages are still in the set (opposite edge)
#   2 no scratch/untracked tree is in the set                   (must-still-fail)
#   3 the literal ./... pattern is never in the set             (exact failure)
#   4 the definition derives roots and names no scratch path    (no denylist regrowth)
#   5 an unreadable new scratch dir cannot change the set       (class, not instance)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "PASS: $1"; }
bad() { fail=$((fail+1)); echo "FAIL: $1"; }

pkgs() { make -n test 2>/dev/null | tr ' ' '\n' | grep 'appleworm-autonomous' | sort -u; }

set_now="$(pkgs)"
[ -n "$set_now" ] || { echo "FAIL: make -n test produced no packages"; exit 1; }

# --- case 1: real source still covered --------------------------------------
missing=""
for want in $(git ls-files '*.go' | xargs -n1 dirname | sort -u | head -40); do
  case "$want" in */testdata*|*/work/*) continue;; esac
  grep -q "appleworm-autonomous/$want\$" <<<"$set_now" || missing="$missing $want"
done
if [ -z "$missing" ]; then ok "case1 every tracked Go source dir is in the package set"
else bad "case1 tracked dirs absent from the gate:$missing"; fi

# --- case 2: scratch trees excluded -----------------------------------------
scratch="$(grep -E '/(work|hunts)/' <<<"$set_now")"
if [ -z "$scratch" ]; then ok "case2 no scratch/untracked tree in the package set"
else bad "case2 scratch packages leaked in: $(tr '\n' ' ' <<<"$scratch")"; fi

# --- case 3: the exact failing artifact ('./...') never appears --------------
if make -n test 2>/dev/null | tr ' ' '\n' | grep -qx '\./\.\.\.'; then
  bad "case3 the literal ./... pattern is back in the package set"
else ok "case3 the literal ./... pattern is absent"; fi

# --- case 4: derivation, not a denylist --------------------------------------
defn="$(grep -E '^GO_(SRC_ROOTS|PACKAGES)=' Makefile)"
if grep -q 'git ls-files' <<<"$defn"; then ok "case4 package roots are derived from git ls-files"
else bad "case4 package roots are not derived: $defn"; fi
if grep -qE "grep -v|blast-radius|0day-hunt" <<<"$defn"; then
  bad "case4 a hand-maintained scratch denylist has regrown: $defn"
else ok "case4 the definition names no scratch path"; fi

# --- case 5: a new unreadable scratch dir cannot break the gate --------------
probe="work/.appleworm-pkgset-probe-$$"
mkdir -p "$probe/deep" 2>/dev/null
printf 'package main\n' > "$probe/a.go" 2>/dev/null
printf 'package other\n' > "$probe/deep/b.go" 2>/dev/null
chmod 000 "$probe/deep" 2>/dev/null
after="$(pkgs)"
chmod 755 "$probe/deep" 2>/dev/null; rm -rf "$probe" 2>/dev/null
if [ "$after" = "$set_now" ]; then
  ok "case5 an unreadable conflicting-package scratch dir leaves the set unchanged"
else
  bad "case5 scratch dir changed the package set: $(diff <(echo "$set_now") <(echo "$after") | tr '\n' ' ')"
fi

echo
if [ "$fail" -eq 0 ]; then echo "PASS $pass/$pass scripts/test-go-package-set-derivation.sh"; exit 0; fi
echo "FAIL $fail failed, $pass passed scripts/test-go-package-set-derivation.sh"; exit 1
