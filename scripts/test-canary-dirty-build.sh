#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-canary-dirty-build.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

make_repo() {
  local dir="$1"
  mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" config user.email test@example.com
  git -C "$dir" config user.name test
  printf 'initial\n' > "$dir/tracked.txt"
  git -C "$dir" add tracked.txt
  git -C "$dir" commit -q -m init
}

run_refusal_case() {
  local name="$1"
  local repo="$TMP/$name"
  make_repo "$repo"
  shift
  "$@" "$repo"

  set +e
  APPLEWORM_ROOT="$repo" zsh "$ROOT/scripts/canary-restart.sh" --build >"$TMP/$name.out" 2>&1
  local rc="$?"
  set -e

  if [[ "$rc" == "0" ]]; then
    echo "expected canary --build to refuse dirty source for $name" >&2
    cat "$TMP/$name.out" >&2
    exit 1
  fi
  if ! grep -q 'DIRTY_SOURCE_REFUSED' "$TMP/$name.out"; then
    echo "expected DIRTY_SOURCE_REFUSED for $name" >&2
    cat "$TMP/$name.out" >&2
    exit 1
  fi
  if [[ -e "$repo/bin/appleworm-mem.new" ]]; then
    echo "canary created appleworm-mem.new despite dirty-source refusal for $name" >&2
    exit 1
  fi
}

run_refusal_case tracked-modified bash -c 'printf dirty >> "$1/tracked.txt"' _
run_refusal_case untracked-file bash -c 'printf dirty > "$1/untracked.txt"' _

if ! grep -q 'runtime-dirty-filter' "$ROOT/scripts/canary-restart.sh"; then
  echo "expected canary --build dirty gate to use appleworm-mem runtime-dirty-filter" >&2
  exit 1
fi

echo "ok - test-canary-dirty-build"
