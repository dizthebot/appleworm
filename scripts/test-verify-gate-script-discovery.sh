#!/bin/bash
# Paired adversarial checker for the `make verify` shell-test gate.
#
# Failure reproduced: `make verify` invoked exactly two shell tests by name
# (`test-git-head-rewind-check.sh`, `test-tart-sipon-ipsw-packer.sh`) while 23
# `scripts/test-*.sh` existed. 21 guards -- including every tart-base-refresh
# guard -- sat outside the documented gate and could regress silently. This is
# the same drift class the Makefile already documents for runner tests.
#
# Cases:
#   1 no hardcoded per-test invocation survives in the verify target (discovery, not a list)
#   2 the discovery loop passes when every discovered test passes  (opposite edge)
#   3 the discovery loop FAILS when one discovered test fails      (must-still-fail)
#   4 a zsh-shebang test that bash cannot run still passes         (shebang dispatch)
#   5 a shebang-less test still runs under the /bin/bash default
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MAKEFILE="$ROOT/Makefile"
BEGIN=APPLEWORM_SCRIPT_TEST_DISCOVERY_BEGIN
END=APPLEWORM_SCRIPT_TEST_DISCOVERY_END
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "PASS: $1"; }
bad()  { fail=$((fail+1)); echo "FAIL: $1"; }

[ -f "$MAKEFILE" ] || { echo "FAIL: no Makefile at $MAKEFILE"; exit 1; }

# The gate body, translated from make syntax to plain shell.
extract_loop() {
  awk -v b="$BEGIN" -v e="$END" '$0 ~ b {on=1; next} $0 ~ e {on=0} on' "$MAKEFILE" \
    | sed -e 's/^\t//' -e 's/^@//' -e 's/\$\$/$/g'
}

loop="$(extract_loop)"
[ -n "$loop" ] || { echo "FAIL: no $BEGIN/$END block in Makefile"; exit 1; }

# --- case 1: the verify target must discover, not enumerate -------------------
# Any literal `scripts/test-<name>.sh` (i.e. not the `scripts/test-*.sh` glob)
# inside the verify recipe is a hand-maintained list entry.
verify_body="$(awk '/^verify:/{on=1} on{print} on && /^$/{exit}' "$MAKEFILE")"
hardcoded="$(printf '%s\n' "$verify_body" | grep -o 'scripts/test-[A-Za-z0-9_-]*\.sh' | sort -u)"
if [ -z "$hardcoded" ]; then
  ok "case1 verify target names no individual shell test (auto-discovery)"
else
  bad "case1 verify target still hardcodes: $(echo "$hardcoded" | tr '\n' ' ')"
fi
if printf '%s\n' "$verify_body" | grep -q 'scripts/test-\*\.sh'; then
  ok "case1 verify target globs scripts/test-*.sh"
else
  bad "case1 verify target does not glob scripts/test-*.sh"
fi

run_loop() { # $1 = sandbox dir
  # RED/NC are make variables that make expands before the recipe reaches the
  # shell; the extracted replica has to supply them itself.
  ( cd "$1"; RED=""; NC=""; eval "$loop" ) >"$1/out" 2>&1
  echo $?
}

new_sandbox() {
  d="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-verifygate.XXXXXX")"
  mkdir -p "$d/scripts"
  echo "$d"
}

# --- case 2: all discovered tests pass -> loop passes -------------------------
d="$(new_sandbox)"
printf '#!/bin/bash\nexit 0\n' > "$d/scripts/test-alpha.sh"
printf '#!/bin/bash\nexit 0\n' > "$d/scripts/test-beta.sh"
rc="$(run_loop "$d")"
if [ "$rc" = 0 ]; then ok "case2 loop exits 0 when all discovered tests pass"
else bad "case2 expected 0, got $rc: $(cat "$d/out")"; fi
if grep -q "script tests: 2 passed" "$d/out"; then
  ok "case2 loop reports the discovered count"
else bad "case2 missing discovered count: $(cat "$d/out")"; fi
rm -rf "$d"

# --- case 3: MUST STILL FAIL when a discovered test fails ---------------------
d="$(new_sandbox)"
printf '#!/bin/bash\nexit 0\n' > "$d/scripts/test-alpha.sh"
printf '#!/bin/bash\necho boom; exit 3\n' > "$d/scripts/test-zulu.sh"
rc="$(run_loop "$d")"
if [ "$rc" != 0 ]; then ok "case3 loop fails when a newly added test fails (rc=$rc)"
else bad "case3 loop swallowed a failing discovered test"; fi
if grep -q "FAIL scripts/test-zulu.sh" "$d/out"; then
  ok "case3 loop names the failing test"
else bad "case3 did not name the failing test: $(cat "$d/out")"; fi
rm -rf "$d"

# --- case 4: zsh-only test must be dispatched to zsh, not bash ----------------
if [ -x /bin/zsh ]; then
  d="$(new_sandbox)"
  printf '#!/bin/zsh\nprint ok || exit 9\nexit 0\n' > "$d/scripts/test-zshonly.sh"
  bash "$d/scripts/test-zshonly.sh" >/dev/null 2>&1
  if [ $? -ne 0 ]; then
    rc="$(run_loop "$d")"
    if [ "$rc" = 0 ]; then ok "case4 zsh-shebang test dispatched to zsh (bash would fail it)"
    else bad "case4 loop forced bash on a zsh test: $(cat "$d/out")"; fi
  else
    ok "case4 skipped (this bash runs zsh builtins)"
  fi
  rm -rf "$d"
else
  ok "case4 skipped (no /bin/zsh)"
fi

# --- case 5: shebang-less test falls back to /bin/bash ------------------------
d="$(new_sandbox)"
printf 'exit 0\n' > "$d/scripts/test-noshebang.sh"
rc="$(run_loop "$d")"
if [ "$rc" = 0 ]; then ok "case5 shebang-less test runs under the /bin/bash default"
else bad "case5 expected 0, got $rc: $(cat "$d/out")"; fi
rm -rf "$d"

echo
if [ "$fail" -eq 0 ]; then
  echo "PASS $pass/$pass scripts/test-verify-gate-script-discovery.sh"; exit 0
fi
echo "FAIL $fail failed, $pass passed scripts/test-verify-gate-script-discovery.sh"; exit 1
