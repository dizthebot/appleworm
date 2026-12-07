#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
RUNNER="$ROOT/scripts/bounded-observer-trigger.sh"
TMP="$(mktemp -d /tmp/appleworm-bounded-observer-trigger-test.XXXXXX)"

cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT

cat >"$TMP/observer.sh" <<'SH'
#!/bin/bash
if (($#)); then
  printf '%s\n' "$@" >"${APPLEWORM_TEST_TMP:?}/observer-args"
fi
trap 'exit 0' TERM INT
while :; do sleep 1; done
SH
cat >"$TMP/baseline.sh" <<'SH'
#!/bin/bash
test -f "$1/observer-live" || exit 41
printf 'baseline\n' >>"$1/order"
SH
cat >"$TMP/trigger.sh" <<'SH'
#!/bin/bash
grep -qx baseline "$1/order" || exit 42
printf 'trigger\n' >>"$1/order"
SH
chmod +x "$TMP/observer.sh" "$TMP/baseline.sh" "$TMP/trigger.sh"

export APPLEWORM_TEST_TMP="$TMP"
output="$(
  env PATH=/usr/bin:/bin "$RUNNER" --deadline 5 --observer-ready-file "$TMP/observer-live" \
    --observer "$TMP/observer.sh" --style compact --literal=-n \
    --baseline "$TMP/baseline.sh" "$TMP" \
    --trigger "$TMP/trigger.sh" "$TMP"
)"
grep -q '^OBSERVER_READY=1$' <<<"$output"
grep -q '^BASELINE_COMPLETE=1$' <<<"$output"
grep -q '^TARGET_TRIGGER_SENT=1$' <<<"$output"
grep -q '^CLEANUP_COMPLETE=1$' <<<"$output"
test "$(cat "$TMP/order")" = $'baseline\ntrigger'
test "$(cat "$TMP/observer-args")" = $'--style\ncompact\n--literal=-n'
test ! -e "$TMP/observer-live"

set +e
unknown_option_output="$(
  "$RUNNER" --unknown-wrapper-option --deadline 5 \
    --observer-ready-file "$TMP/observer-live" \
    --observer "$TMP/observer.sh" \
    --baseline "$TMP/baseline.sh" "$TMP" \
    --trigger "$TMP/trigger.sh" "$TMP" 2>&1
)"
unknown_option_rc=$?
set -e
test "$unknown_option_rc" -eq 64
grep -q '^usage:' <<<"$unknown_option_output"
test ! -e "$TMP/observer-live"

cat >"$TMP/fail-baseline.sh" <<'SH'
#!/bin/bash
exit 17
SH
cat >"$TMP/must-not-run.sh" <<'SH'
#!/bin/bash
touch "$1/trigger-ran"
SH
chmod +x "$TMP/fail-baseline.sh" "$TMP/must-not-run.sh"

set +e
failure_output="$(
  "$RUNNER" --deadline 5 --observer-ready-file "$TMP/observer-live" \
    --observer "$TMP/observer.sh" \
    --baseline "$TMP/fail-baseline.sh" \
    --trigger "$TMP/must-not-run.sh" "$TMP" 2>&1
)"
failure_rc=$?
set -e
test "$failure_rc" -eq 17
grep -q '^OBSERVER_READY=1$' <<<"$failure_output"
grep -q '^BASELINE_COMPLETE=0 rc=17$' <<<"$failure_output"
grep -q '^TARGET_TRIGGER_SENT=0$' <<<"$failure_output"
grep -q '^CLEANUP_COMPLETE=1$' <<<"$failure_output"
test ! -e "$TMP/trigger-ran"
test ! -e "$TMP/observer-live"

cat >"$TMP/slow-baseline.sh" <<'SH'
#!/bin/bash
sleep 5
SH
chmod +x "$TMP/slow-baseline.sh"

set +e
timeout_output="$(
  env PATH=/usr/bin:/bin "$RUNNER" --deadline 1 --observer-ready-file "$TMP/observer-live" \
    --observer "$TMP/observer.sh" \
    --baseline "$TMP/slow-baseline.sh" \
    --trigger "$TMP/must-not-run.sh" "$TMP" 2>&1
)"
timeout_rc=$?
set -e
test "$timeout_rc" -eq 124
grep -q '^OBSERVER_READY=1$' <<<"$timeout_output"
grep -q '^BASELINE_COMPLETE=0 rc=124$' <<<"$timeout_output"
grep -q '^TARGET_TRIGGER_SENT=0$' <<<"$timeout_output"
grep -q '^CLEANUP_COMPLETE=1$' <<<"$timeout_output"
test ! -e "$TMP/trigger-ran"
test ! -e "$TMP/observer-live"

echo "bounded observer/trigger lifecycle contract: PASS"
