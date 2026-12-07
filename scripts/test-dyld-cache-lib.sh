#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.." || exit 1
. "$PWD/scripts/dyld-cache-lib.sh"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-dyld-cache-lib.XXXXXX")"
out="$tmp/out.txt"
trap 'rm -rf "$tmp"' EXIT

write_cache() {
  local dir="$1"
  shift
  mkdir -p "$dir"
  printf 'header\n' > "$dir/dyld_shared_cache_arm64e"
  local suffix
  for suffix in "$@"; do
    printf 'subcache\n' > "$dir/dyld_shared_cache_arm64e${suffix}"
  done
}

write_cache "$tmp/single"
appleworm_dyld_cache_looks_complete "$tmp/single/dyld_shared_cache_arm64e"

write_cache "$tmp/complete" ".01" ".02.dylddata" ".07.dyldreadonly" ".map"
appleworm_dyld_cache_looks_complete "$tmp/complete/dyld_shared_cache_arm64e"

write_cache "$tmp/incomplete" ".07.dyldreadonly" ".10.dylddata" ".11" ".atlas" ".map"
if appleworm_dyld_cache_looks_complete "$tmp/incomplete/dyld_shared_cache_arm64e"; then
  echo "incomplete split cache passed completeness check" >&2
  exit 1
fi

write_cache "$tmp/work/variant-diff/new/25F84__MacOS" ".07.dyldreadonly" ".10.dylddata" ".11" ".atlas" ".map"
write_cache "$tmp/work/variant-diff/old/25F80__MacOS" ".01" ".02.dylddata"
cache="$tmp/work/variant-diff/old/25F80__MacOS/dyld_shared_cache_arm64e"
sha="$(shasum -a 256 "$cache" | awk '{print $1}')"
printf '{"build":"25F80","cache_sha256":"%s"}\n' "$sha" > "$cache.appleworm-provenance.json"

if appleworm_find_complete_extracted_dyld_cache "$tmp/work/variant-diff" "25F84" >"$out"; then
  echo "incomplete 25F84 extraction was returned as reusable" >&2
  cat "$out" >&2
  exit 1
fi

found="$(appleworm_find_complete_extracted_dyld_cache "$tmp/work/variant-diff" "25F80")"
case "$found" in
  */25F80__MacOS/dyld_shared_cache_arm64e) ;;
  *)
    echo "complete 25F80 extraction was not found: $found" >&2
    exit 1
    ;;
esac

# A complete cache without producer provenance must not suppress exact-build
# restaging. Directory labels alone are not build identity.
write_cache "$tmp/work/variant-diff/old/25F81__MacOS" ".01"
if appleworm_find_complete_extracted_dyld_cache "$tmp/work/variant-diff" "25F81" >"$out"; then
  echo "complete cache without provenance was returned as reusable" >&2
  exit 1
fi

found="$(appleworm_find_complete_extracted_dyld_cache "$tmp/work/variant-diff" "25F80")"
case "$found" in
  */25F80__MacOS/dyld_shared_cache_arm64e) ;;
  *) echo "matching provenance cache was not returned: $found" >&2; exit 1 ;;
esac

write_cache "$tmp/live" ".01" ".02.dylddata"
staged="$(appleworm_stage_live_dyld_cache "$tmp/live/dyld_shared_cache_arm64e" "$tmp/stage-work/variant-diff" "25F90" "MacOS")"
case "$staged" in
  */stage-work/variant-diff/new/25F90__MacOS/dyld_shared_cache_arm64e) ;;
  *)
    echo "live dyld cache was not staged into the expected variant-diff side: $staged" >&2
    exit 1
    ;;
esac
[ -s "$tmp/stage-work/variant-diff/new/25F90__MacOS/dyld_shared_cache_arm64e.01" ] || {
  echo "live dyld stage missed required .01 subcache" >&2
  exit 1
}

write_cache "$tmp/live-incomplete" ".07.dyldreadonly"
if appleworm_stage_live_dyld_cache "$tmp/live-incomplete/dyld_shared_cache_arm64e" "$tmp/stage-work/variant-diff" "25F91" "MacOS" >"$out"; then
  echo "incomplete live dyld cache was staged: $(cat "$out")" >&2
  exit 1
fi

grep -q 'dyld-cache-lib.sh' scripts/variant-stage.sh
grep -q 'dyld-cache-lib.sh' scripts/variant-refresh.sh
grep -q 'appleworm_find_complete_extracted_dyld_cache' scripts/variant-stage.sh
grep -q 'appleworm_find_complete_extracted_dyld_cache' scripts/variant-refresh.sh
grep -q 'appleworm_stage_live_dyld_cache' scripts/tart-base-refresh.sh

# --- appleworm_component_tree_looks_staged: paired adversarial coverage -------------
# RED case: a marker-only tree (side resolved from an already-extracted cache, so
# `ipsw extract --files` never ran) must NOT count as staged.
mkdir -p "$tmp/components-empty"
: > "$tmp/components-empty/.components_extracted"
: > "$tmp/components-empty/.components_extracted.deadbeefcafe"
if appleworm_component_tree_looks_staged "$tmp/components-empty"; then
  echo "marker-only component tree was reported as staged" >&2
  exit 1
fi

# Opposite edge: a genuinely staged tree must still be accepted.
mkdir -p "$tmp/components-staged/usr/sbin"
printf '\xcf\xfa\xed\xfe' > "$tmp/components-staged/usr/sbin/cupsd"
: > "$tmp/components-staged/.components_extracted"
if ! appleworm_component_tree_looks_staged "$tmp/components-staged"; then
  echo "staged component tree was reported as empty" >&2
  exit 1
fi

mkdir -p "$tmp/components-no-policy/usr/libexec"
printf 'binary\n' > "$tmp/components-no-policy/usr/libexec/example"
if appleworm_component_tree_looks_staged "$tmp/components-no-policy" policy; then
  echo "component tree without sandbox profiles must not satisfy policy staging" >&2
  exit 1
fi
mkdir -p "$tmp/components-policy/System/Library/Sandbox/Profiles"
printf '(version 1)\n' > "$tmp/components-policy/System/Library/Sandbox/Profiles/application.sb"
if ! appleworm_component_tree_looks_staged "$tmp/components-policy" policy; then
  echo "component tree with a sandbox profile must satisfy policy staging" >&2
  exit 1
fi

# Missing tree is not staged.
if appleworm_component_tree_looks_staged "$tmp/components-absent"; then
  echo "absent component tree was reported as staged" >&2
  exit 1
fi

grep -q 'appleworm_component_tree_looks_staged' scripts/variant-refresh.sh
grep -q 'COMPONENT_STAGE_BLOCKED' scripts/variant-refresh.sh

echo "dyld-cache-lib tests: PASS"
