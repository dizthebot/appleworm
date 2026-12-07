#!/bin/bash
# Paired adversarial coverage for harness reachability in scripts/deploy-m2.sh.
#
# RED case: every tracked regression harness must be reachable from the deploy gate. The
# hand-enumerated list this guard replaces left 77 harnesses unreachable, including all six
# scripts/test-tart-base-refresh-*.sh paired-adversarial harnesses. A harness no gate runs is
# not a regression test.
#
# Opposite-edge cases: the discovery patterns must NOT sweep in non-harness sources (a
# false-positive gate that runs scripts/self_audit.py or runner/pipeline-metrics.mjs as a test
# would break every deploy); the shebang must pick the interpreter so a zsh-only harness is
# never run under bash; and no hand-enumerated harness invocation may creep back in beside the
# discovery loop, because that is how the drift started.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
DEPLOY="scripts/deploy-m2.sh"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok: $*"; }

# Patterns are read from the deploy script itself, so this guard cannot drift away from it.
patterns_line="$(grep -n "git ls-files -z -- 'runner/test-" "$DEPLOY" | head -1 || true)"
[ -n "$patterns_line" ] || { echo "FAIL: no harness discovery loop found in $DEPLOY" >&2; exit 1; }
# macOS ships bash 3.2, which has no mapfile.
PATTERNS=()
while IFS= read -r pat; do
  [ -n "$pat" ] && PATTERNS+=("$pat")
done < <(printf '%s\n' "$patterns_line" | grep -o "'[^']*'" | tr -d "'")
[ "${#PATTERNS[@]}" -ge 1 ] || { echo "FAIL: could not extract discovery patterns" >&2; exit 1; }

# ------------------------------------------------------------------- RED
DISCOVERED="$(git ls-files -- "${PATTERNS[@]}" | sort)"
TRACKED_HARNESSES="$(git ls-files | grep -E '(^|/)(test-[^/]*\.(sh|mjs)|test_[^/]*\.py|[^/]*\.test\.mjs)$' | grep -E '^(scripts|runner)/' | sort)"
MISSING="$(comm -23 <(printf '%s\n' "$TRACKED_HARNESSES") <(printf '%s\n' "$DISCOVERED"))"
if [ -n "$MISSING" ]; then
  fail "RED: tracked harnesses unreachable from the deploy gate:"$'\n'"$MISSING"
else
  ok "RED: every tracked scripts//runner harness is reachable from the deploy discovery patterns ($(printf '%s\n' "$DISCOVERED" | wc -l | tr -d ' ') harnesses)"
fi

# ------------------------------- opposite edge 1: discovery must not sweep in non-harnesses
NON_HARNESS=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  case "$(basename "$f")" in
    test-*|test_*|*.test.mjs) ;;
    *) fail "opposite-edge: discovery selected non-harness source $f"; NON_HARNESS=1 ;;
  esac
done <<<"$DISCOVERED"
for must_not in scripts/self_audit.py runner/pipeline-metrics.mjs runner/overseer.mjs scripts/deploy-m2.sh; do
  if printf '%s\n' "$DISCOVERED" | grep -qx "$must_not"; then
    fail "opposite-edge: discovery selected production source $must_not"; NON_HARNESS=1
  fi
done
[ "$NON_HARNESS" = 0 ] && ok "opposite-edge: discovery selects only harnesses, never production sources"

# --------------------------------- opposite edge 2: interpreter comes from the shebang
grep -q 'case "$(head -1 "$harness")" in' "$DEPLOY" \
  && ok "opposite-edge: the deploy loop picks the interpreter from the shebang" \
  || fail "opposite-edge: the deploy loop no longer derives the interpreter from the shebang; zsh-only harnesses will fail under bash"

for zsh_harness in $(printf '%s\n' "$DISCOVERED" | grep '\.sh$'); do
  head -1 "$zsh_harness" | grep -q zsh || continue
  bash -n "$zsh_harness" >/dev/null 2>&1 || ok "opposite-edge: $zsh_harness is zsh-only and is correctly not bash-dispatched"
done

# ------------------- opposite edge 3: no hand-enumerated harness invocation may return
REENUMERATED=""
while IFS= read -r f; do
  [ -n "$f" ] || continue
  if grep -qE "^[[:space:]]*(bash|zsh|sh|node|python3)[[:space:]]+$f[[:space:]]*$" "$DEPLOY"; then
    REENUMERATED="$REENUMERATED$f"$'\n'
  fi
done <<<"$DISCOVERED"
if [ -n "$REENUMERATED" ]; then
  fail "opposite-edge: hand-enumerated harness invocations reappeared in $DEPLOY (they double-run and re-open the drift):"$'\n'"$REENUMERATED"
else
  ok "opposite-edge: no hand-enumerated harness invocation remains beside the discovery loop"
fi

[ "$FAIL" = 0 ] && echo "PASS scripts/test-deploy-harness-discovery.sh"
exit "$FAIL"
