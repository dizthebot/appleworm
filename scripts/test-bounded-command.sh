#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
wrapper="$root/scripts/bounded-command.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-bounded-command-test.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

descendants() {
  local parent="$1"
  local child
  while IFS= read -r child; do
    [[ -n "$child" ]] || continue
    descendants "$child"
    echo "$child"
  done < <(/usr/bin/pgrep -P "$parent" 2>/dev/null || true)
}

terminate_tree() {
  local signal="$1"
  local root_pid="$2"
  local pid
  while IFS= read -r pid; do
    kill "-$signal" "$pid" 2>/dev/null || true
  done < <(descendants "$root_pid")
  kill "-$signal" "$root_pid" 2>/dev/null || true
}

set +e
timeout_output="$("$wrapper" --deadline 1 -- /bin/bash -c \
  'sleep 30 & child=$!; echo "$child" > "$1"; wait "$child"' _ "$tmp/child.pid" 2>&1)"
timeout_rc=$?
set -e
[[ "$timeout_rc" -eq 124 ]] || {
  echo "expected timeout rc=124, got rc=$timeout_rc output=$timeout_output" >&2
  exit 1
}
grep -q '^DEADLINE_EXCEEDED=1$' <<<"$timeout_output"
child_pid="$(cat "$tmp/child.pid")"
if kill -0 "$child_pid" 2>/dev/null; then
  echo "deadline left descendant pid=$child_pid alive" >&2
  exit 1
fi

set +e
ordinary_output="$("$wrapper" --deadline 5 -- /bin/bash -c 'echo ORDINARY_EXIT=1; exit 7' 2>&1)"
ordinary_rc=$?
set -e
[[ "$ordinary_rc" -eq 7 ]] || {
  echo "expected ordinary rc=7, got rc=$ordinary_rc output=$ordinary_output" >&2
  exit 1
}
grep -q '^ORDINARY_EXIT=1$' <<<"$ordinary_output"
if grep -q '^DEADLINE_EXCEEDED=1$' <<<"$ordinary_output"; then
  echo "ordinary exit was mislabeled as timeout" >&2
  exit 1
fi

"$wrapper" --deadline 30 -- /usr/bin/tail -f /dev/null >"$tmp/poll.out" 2>&1 &
poll_pid=$!
sleep 0.5
long_watchdog_sleep=0
while IFS= read -r pid; do
  cmd="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  if [[ "$cmd" == *"sleep 30"* ]]; then
    long_watchdog_sleep=1
  fi
done < <(descendants "$poll_pid")
terminate_tree TERM "$poll_pid"
sleep 0.2
terminate_tree KILL "$poll_pid"
wait "$poll_pid" 2>/dev/null || true
[[ "$long_watchdog_sleep" -eq 0 ]] || {
  echo "deadline watchdog used one long sleep instead of short wall-clock polling" >&2
  exit 1
}

fast_start="$(perl -MTime::HiRes=time -e 'print time')"
set +e
fast_output="$("$wrapper" --deadline 4 -- /bin/bash -c 'echo FAST_EXIT=1' 2>&1)"
fast_rc=$?
set -e
fast_elapsed="$(perl -MTime::HiRes=time -e 'printf "%.3f", time - $ARGV[0]' "$fast_start")"
[[ "$fast_rc" -eq 0 ]] || {
  echo "expected fast rc=0, got rc=$fast_rc output=$fast_output" >&2
  exit 1
}
grep -q '^FAST_EXIT=1$' <<<"$fast_output"
if ! perl -e 'exit(($ARGV[0] < 2.0) ? 0 : 1)' "$fast_elapsed"; then
  echo "fast command substitution waited for deadline sleep elapsed=${fast_elapsed}s" >&2
  exit 1
fi

set +e
"$wrapper" --deadline 0 -- /usr/bin/true >/dev/null 2>&1
invalid_rc=$?
set -e
[[ "$invalid_rc" -eq 64 ]] || {
  echo "expected invalid deadline rc=64, got rc=$invalid_rc" >&2
  exit 1
}

cat > "$tmp/ipsw" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "dyld" && "${2:-}" == "xref" && "${IPSW_XREF_MODE:-}" == "objc-error" ]]; then
  echo 'failed to parse objc data for image libobjc.A.dylib: ObjC relative method selectors require the shared cache selector base' >&2
  exit 0
fi
if [[ "${1:-}" == "dyld" && "${2:-}" == "xref" && "${IPSW_XREF_MODE:-}" == "empty" ]]; then
  exit 0
fi
if [[ "${1:-}" == "dyld" && "${2:-}" == "xref" && "${IPSW_XREF_MODE:-}" == "progress-only" ]]; then
  echo 'Searching for xrefs...'
  exit 0
fi
if [[ "${1:-}" == "dyld" && "${2:-}" == "xref" && "${IPSW_XREF_MODE:-}" == "address" ]]; then
  echo '0x19cc84f00 -> 0x19cc77280'
  exit 0
fi
printf 'IPSW_ARGS=%s\n' "$*"
if [[ "${1:-}" == "dyld" && "${2:-}" == "xref" ]]; then
  echo '0x19cc84f00 -> 0x19cc77280'
fi
EOF
chmod +x "$tmp/ipsw"
set +e
subcache_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld a2s -i "$tmp/dyld_shared_cache_arm64e.01" 0x1234 2>&1)"
subcache_rc=$?
set -e
[[ "$subcache_rc" -eq 64 && "$subcache_output" == INVALID_DYLD_CACHE_INPUT:* ]] || {
  echo "expected typed subcache rejection, got rc=$subcache_rc output=$subcache_output" >&2
  exit 1
}
primary_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld a2s -i "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
grep -q 'IPSW_ARGS=dyld a2s -i .*dyld_shared_cache_arm64e 0x1234' <<<"$primary_output"
parent_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld a2s -i "$tmp/cache.01/dyld_shared_cache_arm64e" 0x1234 2>&1)"
grep -q 'IPSW_ARGS=dyld a2s -i .*cache.01/dyld_shared_cache_arm64e 0x1234' <<<"$parent_output"
other_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld disass -i "$tmp/dyld_shared_cache_arm64e.01" 0x1234 2>&1)"
grep -q 'IPSW_ARGS=dyld disass -i .*dyld_shared_cache_arm64e.01 0x1234' <<<"$other_output"

set +e
ambiguous_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld image "$tmp/dyld_shared_cache_arm64e" WebKit 2>&1)"
ambiguous_rc=$?
set -e
[[ "$ambiguous_rc" -eq 64 && "$ambiguous_output" == INVALID_DYLD_IMAGE_INPUT:* ]] || {
  echo "expected bare image name rejection, got rc=$ambiguous_rc output=$ambiguous_output" >&2
  exit 1
}
full_image_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld image "$tmp/dyld_shared_cache_arm64e" /System/Library/Frameworks/WebKit.framework/Versions/A/WebKit 2>&1)"
grep -q 'IPSW_ARGS=dyld image .* /System/Library/Frameworks/WebKit.framework/Versions/A/WebKit' <<<"$full_image_output"
set +e
ambiguous_symaddr_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld symaddr "$tmp/dyld_shared_cache_arm64e" --image WebKit 0x1234 2>&1)"
ambiguous_symaddr_rc=$?
set -e
[[ "$ambiguous_symaddr_rc" -eq 64 && "$ambiguous_symaddr_output" == INVALID_DYLD_IMAGE_INPUT:* ]] || {
  echo "expected bare symaddr image rejection, got rc=$ambiguous_symaddr_rc output=$ambiguous_symaddr_output" >&2
  exit 1
}

set +e
xref_error_output="$(IPSW_XREF_MODE=objc-error PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld xref --image /System/Library/Frameworks/WebKit.framework/WebKit "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
xref_error_rc=$?
set -e
[[ "$xref_error_rc" -ne 0 && "$xref_error_output" == *'XREF_ORACLE_FAILED=1'* ]] || {
  echo "expected failed xref oracle rejection, got rc=$xref_error_rc output=$xref_error_output" >&2
  exit 1
}
set +e
xref_empty_output="$(IPSW_XREF_MODE=empty PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld xref --image /System/Library/Frameworks/WebKit.framework/WebKit "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
xref_empty_rc=$?
set -e
[[ "$xref_empty_rc" -eq 0 && "$xref_empty_output" == *'XREF_NO_MATCH=1'* && "$xref_empty_output" != *'XREF_ORACLE_FAILED=1'* ]] || {
  echo "expected typed empty xref result, got rc=$xref_empty_rc output=$xref_empty_output" >&2
  exit 1
}
[[ "$xref_empty_output" == *'XREF_CROSS_IMAGE_STUBS_NOT_COVERED=1'* ]] || {
  echo "expected cross-image stub marker on --image NO_MATCH, got $xref_empty_output" >&2
  exit 1
}
xref_all_output="$(IPSW_XREF_MODE=empty PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld xref --all "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
[[ "$xref_all_output" == *'XREF_NO_MATCH=1'* && "$xref_all_output" != *'XREF_CROSS_IMAGE_STUBS_NOT_COVERED=1'* ]] || {
  echo "unexpected stub marker on --all NO_MATCH: $xref_all_output" >&2
  exit 1
}
set +e
xref_progress_output="$(IPSW_XREF_MODE=progress-only PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld xref --image /System/Library/Frameworks/WebKit.framework/WebKit "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
xref_progress_rc=$?
set -e
[[ "$xref_progress_rc" -eq 0 && "$xref_progress_output" == *'XREF_NO_MATCH=1'* && "$xref_progress_output" != *'XREF_ORACLE_FAILED=1'* ]] || {
  echo "expected typed progress-only xref result, got rc=$xref_progress_rc output=$xref_progress_output" >&2
  exit 1
}
xref_address_output="$(IPSW_XREF_MODE=address PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld xref --image /System/Library/Frameworks/WebKit.framework/WebKit "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
grep -q '0x19cc84f00 -> 0x19cc77280' <<<"$xref_address_output"
[[ "$xref_address_output" != *'XREF_CROSS_IMAGE_STUBS_NOT_COVERED=1'* ]]
xref_good_output="$(PATH="$tmp:$PATH" "$wrapper" --deadline 3 -- ipsw dyld xref --image /System/Library/Frameworks/WebKit.framework/WebKit "$tmp/dyld_shared_cache_arm64e" 0x1234 2>&1)"
grep -q 'IPSW_ARGS=dyld xref --image' <<<"$xref_good_output"
[[ "$xref_good_output" != *'XREF_ORACLE_FAILED=1'* ]]

idle_file="$tmp/idle-progress"
: > "$idle_file"
set +e
idle_output="$("$wrapper" --deadline 8 --idle-seconds 1 --progress-file "$idle_file" -- sleep 4 2>&1)"
idle_rc=$?
set -e
[[ "$idle_rc" -eq 125 && "$idle_output" == *'NO_PROGRESS=1'* ]] || {
  echo "expected typed idle termination, got rc=$idle_rc output=$idle_output" >&2
  exit 1
}
progress_output="$("$wrapper" --deadline 8 --idle-seconds 2 --progress-file "$idle_file" -- bash -c 'for i in 1 2 3; do echo "$i" >> "$1"; sleep 1; done' _ "$idle_file" 2>&1)"
[[ "$progress_output" != *'NO_PROGRESS=1'* ]] || {
  echo "progressing child was terminated as idle: $progress_output" >&2
  exit 1
}

echo "bounded-command tests passed"

# --- Progress-stall guard (--stall-log / --stall-seconds / --stall-ignore) ---------------------
noise='Framebuffer update timed out|Requesting full frame'

# 1. a child that appends ONLY ignored lines is killed with the stall code and a typed line.
: >"$tmp/stall.log"
set +e
stall_output="$("$wrapper" --deadline 60 --stall-log "$tmp/stall.log" --stall-seconds 2 --stall-ignore "$noise" -- \
  /bin/bash -c 'while :; do echo "Framebuffer update timed out after 30s" >>"$1"; echo "Requesting full frame buffer update" >>"$1"; sleep 0.2; done' _ "$tmp/stall.log" 2>&1)"
stall_rc=$?
set -e
[[ "$stall_rc" -eq 123 ]] || { echo "expected stall rc=123, got rc=$stall_rc output=$stall_output" >&2; exit 1; }
grep -q "^STALL_EXCEEDED=1 stall_seconds=2 log=$tmp/stall.log$" <<<"$stall_output" || { echo "missing typed stall line: $stall_output" >&2; exit 1; }
if grep -q '^DEADLINE_EXCEEDED=1$' <<<"$stall_output"; then echo "stall mislabeled as deadline" >&2; exit 1; fi

# 2. a child that appends real progress lines within the window is NOT killed.
: >"$tmp/live.log"
set +e
live_output="$("$wrapper" --deadline 60 --stall-log "$tmp/live.log" --stall-seconds 2 --stall-ignore "$noise" -- \
  /bin/bash -c 'for i in 1 2 3 4 5 6 7 8 9 10; do echo "Framebuffer update timed out" >>"$1"; echo "real step $i" >>"$1"; sleep 0.5; done; exit 5' _ "$tmp/live.log" 2>&1)"
live_rc=$?
set -e
[[ "$live_rc" -eq 5 ]] || { echo "expected live rc=5, got rc=$live_rc output=$live_output" >&2; exit 1; }
if grep -q 'STALL_EXCEEDED' <<<"$live_output"; then echo "healthy child flagged as stalled" >&2; exit 1; fi

# 3. a silent child (no log growth at all) stalls too; the window runs from start.
: >"$tmp/silent.log"
set +e
"$wrapper" --deadline 60 --stall-log "$tmp/silent.log" --stall-seconds 2 -- /bin/sleep 30 >/dev/null 2>&1
silent_rc=$?
set -e
[[ "$silent_rc" -eq 123 ]] || { echo "expected silent stall rc=123, got $silent_rc" >&2; exit 1; }

# 4. flags absent: behaviour unchanged (the earlier ordinary/deadline cases) and no stall/deadline output.
set +e
plain_output="$("$wrapper" --deadline 5 -- /bin/bash -c 'sleep 3; exit 0' 2>&1)"
plain_rc=$?
set -e
[[ "$plain_rc" -eq 0 ]] && ! grep -Eq 'STALL_EXCEEDED|DEADLINE_EXCEEDED' <<<"$plain_output" || { echo "no-flag run changed: rc=$plain_rc output=$plain_output" >&2; exit 1; }

# 5. without --stall-ignore every appended line is progress: a child that keeps logging is NOT killed.
: >"$tmp/noignore.log"
set +e
noignore_output="$("$wrapper" --deadline 60 --stall-log "$tmp/noignore.log" --stall-seconds 2 -- \
  /bin/bash -c 'for i in 1 2 3 4 5 6 7 8; do echo "step $i" >>"$1"; sleep 0.5; done; exit 5' _ "$tmp/noignore.log" 2>&1 </dev/null)"
noignore_rc=$?
set -e
[[ "$noignore_rc" -eq 5 ]] || { echo "no-ignore progress killed: expected rc=5, got rc=$noignore_rc output=$noignore_output" >&2; exit 1; }

# 6. --stall-probe: a probe that reports "stalled" (exit 0) kills a child that keeps logging what looks like
#    progress (a screen re-observed every minute), with the stall code and a typed line; a probe that never
#    reports leaves the child's own outcome alone.
cat >"$tmp/probe.sh" <<'PROBE'
#!/bin/bash
n=$(cat "$1" 2>/dev/null || echo 0); echo $((n + 1)) >"$1"; [ "$n" -ge 1 ]
PROBE
chmod +x "$tmp/probe.sh"
: >"$tmp/probe.log"
set +e
probe_output="$("$wrapper" --deadline 60 --stall-log "$tmp/probe.log" --stall-seconds 30 --stall-ignore "$noise" \
  --stall-probe "$tmp/probe.sh $tmp/probe.count" --stall-probe-interval 1 -- \
  /bin/bash -c 'while :; do echo "Observed the same screen" >>"$1"; sleep 0.2; done' _ "$tmp/probe.log" 2>&1 </dev/null)"
probe_rc=$?
set -e
[[ "$probe_rc" -eq 123 ]] || { echo "probe stall: expected rc=123, got rc=$probe_rc output=$probe_output" >&2; exit 1; }
grep -q '^STALL_EXCEEDED=1 .* stall_probe=1$' <<<"$probe_output" || { echo "probe stall missing typed line: $probe_output" >&2; exit 1; }
set +e
quiet_output="$("$wrapper" --deadline 60 --stall-probe false --stall-probe-interval 1 -- /bin/bash -c 'sleep 3; exit 7' 2>&1 </dev/null)"
quiet_rc=$?
set -e
[[ "$quiet_rc" -eq 7 ]] && ! grep -q 'STALL_EXCEEDED' <<<"$quiet_output" || { echo "quiet probe changed the outcome: rc=$quiet_rc output=$quiet_output" >&2; exit 1; }

echo "bounded-command stall tests passed"
