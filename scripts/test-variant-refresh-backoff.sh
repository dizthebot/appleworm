#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/bin" "$TMP/data/intel" "$TMP/work/variant-diff-ios/old/25OLD__iPhone17,1/components/usr/libexec" "$TMP/work/variant-diff-ios/new/26NEW__iPhone17,1/components/usr/libexec" "$TMP/logs" "$TMP/home"
cp "$ROOT/scripts/variant-refresh.sh" "$TMP/scripts/variant-refresh.sh"
cp "$ROOT/scripts/mlx-pause-lock-lib.sh" "$TMP/scripts/mlx-pause-lock-lib.sh"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$TMP/scripts/dyld-cache-lib.sh"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/scripts/bounded-command.sh"

component_line="$(grep -m1 '^COMPONENT_EXTRACT_PATTERN=' "$TMP/scripts/variant-refresh.sh")"
eval "$component_line"
COMPONENT_EXTRACT_PATTERN_ID="$(printf '%s' "$COMPONENT_EXTRACT_PATTERN" | shasum -a 256 | awk '{print substr($1,1,12)}')"

grep -q 'DIFF_OUTER_DEADLINE_SECONDS="${APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS:-5400}"' "$TMP/scripts/variant-refresh.sh" || {
  echo "variant-refresh default diff outer deadline must stay bounded" >&2
  exit 1
}

cat > "$TMP/data/intel/ios_variant_targets.json" <<'JSON'
[
  {"version":"27.0","build":"26NEW","title":"new"},
  {"version":"26.9","build":"25OLD","title":"old"}
]
JSON

write_cache() {
  local path="$1" build="$2" sha
  printf 'cache %s\n' "$build" > "$path"
  sha="$(shasum -a 256 "$path" | awk '{print $1}')"
  printf '{"build":"%s","cache_sha256":"%s","source":"test"}\n' "$build" "$sha" > "$path.appleworm-provenance.json"
}

write_cache "$TMP/work/variant-diff-ios/old/25OLD__iPhone17,1/dyld_shared_cache_arm64e" "25OLD"
write_cache "$TMP/work/variant-diff-ios/new/26NEW__iPhone17,1/dyld_shared_cache_arm64e" "26NEW"
printf 'component\n' > "$TMP/work/variant-diff-ios/old/25OLD__iPhone17,1/components/usr/libexec/old"
printf 'component\n' > "$TMP/work/variant-diff-ios/new/26NEW__iPhone17,1/components/usr/libexec/new"
touch "$TMP/work/variant-diff-ios/old/25OLD__iPhone17,1/components/.components_extracted.$COMPONENT_EXTRACT_PATTERN_ID"
touch "$TMP/work/variant-diff-ios/new/26NEW__iPhone17,1/components/.components_extracted.$COMPONENT_EXTRACT_PATTERN_ID"

cat > "$TMP/bin/appleworm-mem" <<'SH'
#!/bin/sh
if [ "${1:-}" = "variant-materialize" ]; then
  printf 'materialize\n' >> "$APPLEWORM_TEST_MATERIALIZE_CALLS"
  exit 0
fi
if [ "${1:-}" = "diff" ]; then
  printf 'diff\n' >> "$APPLEWORM_TEST_MEM_CALLS"
  sleep 30
  exit 0
fi
exit 2
SH
chmod +x "$TMP/bin/appleworm-mem"

run_refresh() {
  APPLEWORM_TEST_MEM_CALLS="$TMP/mem.calls" \
  APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
  APPLEWORM_VARIANT_TARGET_LIMIT=2 \
  APPLEWORM_VARIANT_MIN_FREE_DISK_GB=0 \
  APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB=0 \
  APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
  APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=1 \
  APPLEWORM_VARIANT_DIFF_NO_PROGRESS_BACKOFF_THRESHOLD=1 \
  APPLEWORM_VARIANT_DIFF_NO_PROGRESS_BACKOFF_SECONDS=3600 \
  HOME="$TMP/home" \
    bash "$TMP/scripts/variant-refresh.sh" --platform ios
}

set +e
run_refresh > "$TMP/first.out" 2>&1
first_rc=$?
run_refresh > "$TMP/second.out" 2>&1
second_rc=$?
set -e

[ "$first_rc" = 1 ] || {
  echo "expected first no-progress diff failure to make the refresh unhealthy" >&2
  cat "$TMP/first.out" >&2
  exit 1
}
[ "$second_rc" = 0 ] || {
  echo "expected active no-progress backoff to skip the pair without failing the pass" >&2
  cat "$TMP/second.out" >&2
  exit 1
}

calls="$(wc -l < "$TMP/mem.calls" | tr -d ' ')"
[ "$calls" = 1 ] || {
  echo "expected exactly one appleworm-mem diff invocation across two runs, got $calls" >&2
  cat "$TMP/first.out" "$TMP/second.out" >&2
  exit 1
}

grep -q "VARIANT_DIFF_NO_PROGRESS" "$TMP/first.out" || {
  echo "first run did not record a no-progress diff failure" >&2
  cat "$TMP/first.out" >&2
  exit 1
}
grep -q "^DEADLINE_EXCEEDED=1$" "$TMP/logs/variant-refresh.log" || {
  echo "first run did not route the hung diff through the outer deadline wrapper" >&2
  cat "$TMP/logs/variant-refresh.log" >&2
  exit 1
}
grep -q "VARIANT_DIFF_BACKOFF" "$TMP/second.out" || {
  echo "second run did not honor the persisted no-progress backoff" >&2
  cat "$TMP/second.out" >&2
  exit 1
}

# An expired timer alone must not retry identical bytes. Changing an input
# remains an admission delta and permits the next attempt.
sed -i '' 's/^blocked_until=.*/blocked_until=0/' "$TMP/work/variant-refresh-backoff/"*.state
run_refresh > "$TMP/expired.out" 2>&1
[ "$(wc -l < "$TMP/mem.calls" | tr -d ' ')" = 1 ] || {
  echo "expired timer retried unchanged diff inputs" >&2
  exit 1
}
grep -q 'unchanged input/producer' "$TMP/expired.out" || {
  cat "$TMP/expired.out" >&2
  exit 1
}
printf 'changed\n' >> "$TMP/work/variant-diff-ios/new/26NEW__iPhone17,1/dyld_shared_cache_arm64e"
future_backoff="$(( $(date +%s) + 3600 ))"
sed -i '' "s/^blocked_until=.*/blocked_until=$future_backoff/" "$TMP/work/variant-refresh-backoff/"*.state
changed_cache="$TMP/work/variant-diff-ios/new/26NEW__iPhone17,1/dyld_shared_cache_arm64e"
changed_sha="$(shasum -a 256 "$changed_cache" | awk '{print $1}')"
printf '{"build":"26NEW","cache_sha256":"%s","source":"test"}\n' "$changed_sha" > "$changed_cache.appleworm-provenance.json"
set +e
run_refresh > "$TMP/changed.out" 2>&1
set -e
[ "$(wc -l < "$TMP/mem.calls" | tr -d ' ')" = 2 ] || {
  echo "changed diff input did not reopen the pair" >&2
  cat "$TMP/changed.out" >&2
  exit 1
}

# Regression: the backoff must survive the resolved input path flipping between
# runs for the same build pair (old/<build>__X -> new/<build>__Y, or IPSW ->
# cache). Previously the key hashed the path, so count reset to 1 every run.
rm -f "$TMP/mem.calls" "$TMP/work/variant-refresh-backoff/"*.state
run_refresh_t2() {
  APPLEWORM_TEST_MEM_CALLS="$TMP/mem.calls" \
  APPLEWORM_TEST_MATERIALIZE_CALLS="$TMP/materialize.calls" \
  APPLEWORM_VARIANT_TARGET_LIMIT=2 \
  APPLEWORM_VARIANT_MIN_FREE_DISK_GB=0 \
  APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB=0 \
  APPLEWORM_VARIANT_MIN_FREE_RAM_GB=0 \
  APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS=1 \
  APPLEWORM_VARIANT_DIFF_NO_PROGRESS_BACKOFF_THRESHOLD=2 \
  APPLEWORM_VARIANT_DIFF_NO_PROGRESS_BACKOFF_SECONDS=3600 \
  HOME="$TMP/home" \
    bash "$TMP/scripts/variant-refresh.sh" --platform ios
}
set +e
run_refresh_t2 > "$TMP/t2-first.out" 2>&1
mv "$TMP/work/variant-diff-ios/old/25OLD__iPhone17,1" "$TMP/work/variant-diff-ios/new/25OLD__iPhone17,1"
run_refresh_t2 > "$TMP/t2-second.out" 2>&1
run_refresh_t2 > "$TMP/t2-third.out" 2>&1
set -e
grep -q "VARIANT_DIFF_NO_PROGRESS: ios pair 25OLD->26NEW count=2 " "$TMP/t2-second.out" || {
  echo "no-progress count reset when the resolved input path changed for the same build pair" >&2
  cat "$TMP/t2-first.out" "$TMP/t2-second.out" >&2
  exit 1
}
grep -q "VARIANT_DIFF_BACKOFF" "$TMP/t2-third.out" || {
  echo "third run did not honor backoff after path flip" >&2
  cat "$TMP/t2-third.out" >&2
  exit 1
}
calls="$(wc -l < "$TMP/mem.calls" | tr -d ' ')"
[ "$calls" = 2 ] || {
  echo "expected two diff invocations before backoff engaged, got $calls" >&2
  exit 1
}

# Opposite edge: a DIFFERENT build pair must not inherit this pair's backoff.
cat > "$TMP/data/intel/ios_variant_targets.json" <<'JSON'
[
  {"version":"27.1","build":"26NEWER","title":"newer"},
  {"version":"27.0","build":"26NEW","title":"new"}
]
JSON
mkdir -p "$TMP/work/variant-diff-ios/new/26NEWER__iPhone17,1/components/usr/libexec"
write_cache "$TMP/work/variant-diff-ios/new/26NEWER__iPhone17,1/dyld_shared_cache_arm64e" "26NEWER"
printf 'component\n' > "$TMP/work/variant-diff-ios/new/26NEWER__iPhone17,1/components/usr/libexec/n"
touch "$TMP/work/variant-diff-ios/new/26NEWER__iPhone17,1/components/.components_extracted.$COMPONENT_EXTRACT_PATTERN_ID"
set +e
run_refresh_t2 > "$TMP/t2-other.out" 2>&1
set -e
if grep -q "VARIANT_DIFF_BACKOFF" "$TMP/t2-other.out"; then
  echo "unrelated build pair inherited another pair's backoff" >&2
  cat "$TMP/t2-other.out" >&2
  exit 1
fi
grep -q "VARIANT_DIFF_NO_PROGRESS: ios pair 26NEW->26NEWER count=1 " "$TMP/t2-other.out" || {
  echo "unrelated build pair did not run its own diff" >&2
  cat "$TMP/t2-other.out" >&2
  exit 1
}

echo "PASS scripts/test-variant-refresh-backoff.sh"
