#!/usr/bin/env bash
# Regression replay: re-run stored PoCs for submitted/CVE leads against a newly
# staged Apple build and record patch-sufficiency rows.
#
# Usage: scripts/regression-replay.sh --build 26Bxxxxx --platform macos

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD=""
PLATFORM="macos"
PROVIDER="${APPLEWORM_POC_RUNNER_PROVIDER:-}"
LOG="${LOG:-}"
DRY_RUN="${APPLEWORM_REGRESSION_REPLAY_DRY_RUN:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build)
      BUILD="$2"
      shift 2
      ;;
    --platform)
      PLATFORM="$2"
      shift 2
      ;;
    --provider)
      PROVIDER="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    *)
      echo "regression-replay: unknown arg $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$BUILD" ]]; then
  BUILD="$(sw_vers -buildVersion)"
fi

log() {
  local msg="[regression-replay $PLATFORM $BUILD] $1"
  echo "$msg"
  if [[ -n "$LOG" ]]; then
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $msg" >> "$LOG"
  fi
}

MEM="$ROOT/bin/appleworm-mem"

log "enumerating regression candidates"

candidates="$($MEM regression-run -sub enumerate -build "$BUILD" 2>/dev/null)" || {
  log "enumerate failed"
  exit 1
}

if [[ -z "$candidates" ]]; then
  log "no candidates"
  exit 0
fi

processed=0
skipped=0
fired=0
sufficient=0
incomplete=0

while IFS= read -r line; do
  lead="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("Lead",""))')"
  surface="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("Surface",""))')"
  ticket="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("Ticket",""))')"
  cve="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("CVE",""))')"
  reason="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("Reason",""))')"
  poc="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("PocPath",""))')"
  trigger="$(echo "$line" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("Trigger",""))')"

  if [[ -z "$lead" ]]; then
    continue
  fi

  # Resolve heuristic paths relative to ROOT.
  poc_abs="$ROOT/$poc"
  trigger_abs="$ROOT/$trigger"

  # Fallback: search work/leads/<lead> for known names if the heuristic misses.
  clean_lead="${lead//:/_}"
  if [[ ! -e "$poc_abs" ]]; then
    for f in "$ROOT/work/leads/$clean_lead/PoC" "$ROOT/work/leads/$clean_lead/poc" "$ROOT/work/leads/$clean_lead/poc.swift"; do
      if [[ -e "$f" ]]; then
        poc_abs="$f"
        break
      fi
    done
  fi
  if [[ ! -e "$trigger_abs" ]]; then
    for f in "$ROOT/work/leads/$clean_lead/trigger.sh" "$ROOT/apple/$clean_lead/trigger.sh"; do
      if [[ -e "$f" ]]; then
        trigger_abs="$f"
        break
      fi
    done
  fi

  if [[ ! -e "$poc_abs" || ! -e "$trigger_abs" ]]; then
    log "skip lead=$lead reason=$reason (poc or trigger missing: poc=$poc_abs trigger=$trigger_abs)"
    ((skipped++)) || true
    continue
  fi

  if [[ "$DRY_RUN" == "1" ]]; then
    log "dry-run lead=$lead reason=$reason"
    ((processed++)) || true
    continue
  fi

  log "run lead=$lead reason=$reason surface=$surface"
  set +e
  output="$($MEM regression-run -sub run -lead "$lead" -build "$BUILD" -poc "$poc_abs" -trigger "$trigger_abs" ${PROVIDER:+-provider "$PROVIDER"} ${ticket:+-ticket "$ticket"} ${cve:+-cve "$cve"} 2>&1)"
  rc=$?
  set -e
  log "result lead=$lead rc=$rc output=$output"
  ((processed++)) || true
  if echo "$output" | grep -q 'status=fired'; then
    ((fired++)) || true
    ((incomplete++)) || true
  elif echo "$output" | grep -q 'verdict=sufficient'; then
    ((sufficient++)) || true
  fi
done <<< "$candidates"

log "done processed=$processed skipped=$skipped fired=$fired sufficient=$sufficient incomplete=$incomplete"
exit 0
