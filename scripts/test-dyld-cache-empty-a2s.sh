#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

. "$ROOT/scripts/dyld-cache-lib.sh"

cache="$TMP/dyld_shared_cache_arm64e"
printf 'cache' > "$cache"
: > "$cache.a2s"

appleworm_dyld_cache_looks_complete "$cache"
if [ -e "$cache.a2s" ]; then
  echo "FAIL: zero-byte addr2sym sidecar survived cache admission" >&2
  exit 1
fi

printf 'valid-a2s' > "$cache.a2s"
appleworm_dyld_cache_looks_complete "$cache"
if [ "$(cat "$cache.a2s")" != "valid-a2s" ]; then
  echo "FAIL: non-empty addr2sym sidecar was changed" >&2
  exit 1
fi

printf '{"build":"test"}\n' > "$cache.appleworm-provenance.json"
appleworm_dyld_cache_looks_complete "$cache"

printf 'tail-only' > "$cache.02"
if appleworm_dyld_cache_looks_complete "$cache"; then
  echo "FAIL: split cache missing its .01 code subcache was admitted" >&2
  exit 1
fi
printf 'code' > "$cache.01"
appleworm_dyld_cache_looks_complete "$cache"

echo "PASS: metadata sidecars are ignored, empty addr2sym is removed, and split-cache .01 remains mandatory"
