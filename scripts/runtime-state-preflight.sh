#!/bin/bash
# Validate AVHS runtime state and, only when explicitly supplied, recover invalid
# or missing artifacts from a non-empty provenance directory.
set -euo pipefail

usage() {
  echo "usage: $0 --root DIR [--recovery-dir DIR]" >&2
  exit 64
}

ROOT=""
RECOVERY_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="${2:-}"; shift 2 ;;
    --recovery-dir) RECOVERY_DIR="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[[ -n "$ROOT" && "$ROOT" == /* ]] || usage

REQUIRED=(
  "memory-snapshot/feedback_apple_standing.md"
  "memory-snapshot/feedback_caller_trace.md"
  "data/reachable_parsers.tsv"
  "data/submitted_surfaces.json"
)

validate_feedback() {
  awk '
    NR == 1 && $0 == "---" { opened=1 }
    /^type:[[:space:]]*feedback[[:space:]]*$/ { typed=1 }
    $0 == "---" { delimiters++ ; next }
    delimiters >= 2 && $0 !~ /^[[:space:]]*$/ { body=1 }
    END { exit !(opened && typed && delimiters >= 2 && body) }
  ' "$1"
}

validate_parsers() {
  grep -Fq $'# boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key' "$1" &&
    # The final six columns are optional for legacy rows; the eight core fields
    # are the minimum parseable inventory record.
    awk -F '\t' '!/^#/ && NF { rows++; if (NF < 8) bad=1 } END { exit !(rows > 0 && !bad) }' "$1"
}

validate_submitted() {
  python3 - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    value = json.load(fh)
assert isinstance(value, dict)
assert isinstance(value.get("entries"), list) and value["entries"]
for entry in value["entries"]:
    assert isinstance(entry, dict)
    assert isinstance(entry.get("token"), str) and entry["token"].strip()
PY
}

validate_artifact() {
  local rel="$1" path="$2"
  [[ -s "$path" ]] || return 1
  case "$rel" in
    memory-snapshot/*.md) validate_feedback "$path" ;;
    data/reachable_parsers.tsv) validate_parsers "$path" ;;
    data/submitted_surfaces.json) validate_submitted "$path" ;;
    *) return 64 ;;
  esac
}

recover_rels=()
failed=0
for rel in "${REQUIRED[@]}"; do
  if validate_artifact "$rel" "$ROOT/$rel" 2>/dev/null; then
    echo "runtime-state-preflight: verified $rel"
    continue
  fi
  if [[ -n "$RECOVERY_DIR" ]] && validate_artifact "$rel" "$RECOVERY_DIR/$rel" 2>/dev/null; then
    recover_rels+=("$rel")
    continue
  fi
  echo "runtime-state-preflight: FAIL $rel is missing/invalid and has no valid recovery input" >&2
  failed=1
done
[[ "$failed" == "0" ]] || exit 1

if [[ "${#recover_rels[@]}" -gt 0 ]]; then
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  backup_root="$ROOT/data/runtime-state-backups/$timestamp"
  log="$ROOT/data/runtime-state-recovery.tsv"
  mkdir -p "$ROOT/data"
  for rel in "${recover_rels[@]}"; do
    src="$RECOVERY_DIR/$rel"
    dst="$ROOT/$rel"
    mkdir -p "$(dirname "$dst")"
    if [[ -e "$dst" ]]; then
      mkdir -p "$backup_root/$(dirname "$rel")"
      cp -p "$dst" "$backup_root/$rel"
    fi
    tmp="$(mktemp "$(dirname "$dst")/.runtime-state.XXXXXX")"
    cp "$src" "$tmp"
    chmod 0644 "$tmp"
    validate_artifact "$rel" "$tmp"
    mv -f "$tmp" "$dst"
    hash="$(shasum -a 256 "$dst" | awk '{print $1}')"
    printf '%s\tpromoted\t%s\t%s\t%s\n' "$timestamp" "$rel" "$hash" "$src" >> "$log"
    echo "runtime-state-preflight: promoted $rel sha256=$hash"
  done
fi

for rel in "${REQUIRED[@]}"; do
  validate_artifact "$rel" "$ROOT/$rel"
done
echo "runtime-state-preflight: OK"
