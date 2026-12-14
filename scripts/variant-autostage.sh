#!/bin/bash
# Deterministic variant staging owner for macOS, iOS, and iPadOS.
#
# Overseer launches this detached when pipeline metrics report missing dyld or
# kernel inputs. Heavyweight work remains in existing guarded scripts:
#   - variant-stage.sh handles network/disk per platform
#   - variant-refresh.sh handles RAM-heavy diffs per platform
#   - variant-kernel-stage.sh materializes kernelcaches as soon as restore IPSWs
#     are staged, so raw IPSW retention can free disk before long refresh work
set -u

# launchd starts this daemon with a minimal PATH (/usr/bin:/bin:/usr/sbin:/sbin), so the
# Homebrew node/ipsw this pass needs are unresolvable there. Self-heal like every other
# APPLEWORM entry script (run-autonomous.sh, run-overseer.sh, run-operator-review.sh) so the
# pass works under launchd, cron, and manual invocation alike.
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"

# Shared readiness predicate (exec-usability, not bare -x): a poisoned vnode passes -x
# yet the exec SIGKILLs, so a bare -x gate would exec a dead binary.
. "$ROOT/scripts/appleworm-mem-bin-lib.sh"
. "$ROOT/scripts/variant-autostage-floor-lib.sh"

LOG="$ROOT/logs/variant-autostage.log"
LOCKDIR="$ROOT/work/variant-autostage.lock"
LAST="$ROOT/work/variant-autostage.last"
LAST_STATUS="$ROOT/work/variant-autostage.last-status"
MARKER="${APPLEWORM_VARIANT_COMPLETE_MARKER:-$ROOT/work/.variant-hunted-complete}"
COOLDOWN_SEC="${APPLEWORM_VARIANT_AUTOSTAGE_COOLDOWN_SEC:-21600}"
FAILURE_COOLDOWN_SEC="${APPLEWORM_VARIANT_AUTOSTAGE_FAILURE_COOLDOWN_SEC:-900}"
# The per-pair diff inside variant-refresh.sh budgets 45m per 3 target images
# (auto-deadline). A full iOS/iPadOS security set needs several hours, so the
# refresh step wrapper must allow multi-hour runs. Default 4h (14400s), overridable.
REFRESH_MAX_SECONDS="${APPLEWORM_VARIANT_REFRESH_MAX_SECONDS:-14400}"
FULL_INSTALLER_MAX_SECONDS="${APPLEWORM_VARIANT_FULL_INSTALLER_MAX_SECONDS:-1800}"
# Demand-stage appends exact CVE build requirements past the curated newest-five
# window. Process every manifest row by default, while the stagers' disk/RAM
# guards and demand admission cap continue to bound actual downloads/extraction.
AUTOSTAGE_TARGET_LIMIT="${APPLEWORM_VARIANT_AUTOSTAGE_TARGET_LIMIT:-0}"
FORCE=0
DRY_RUN=0
ALL_PLATFORMS=(ios ipados macos)

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --dry-run) DRY_RUN=1 ;;
  esac
done

mkdir -p "$ROOT/logs" "$ROOT/work"

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"
}

# --- autostage-lock-acquire begin
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  owner_pid="$(cat "$LOCKDIR/owner.pid" 2>/dev/null || true)"
  if [[ -n "$owner_pid" ]] && kill -0 "$owner_pid" 2>/dev/null; then
    log "another variant-autostage owns $LOCKDIR pid=$owner_pid; no-op."
    exit 0
  fi
  # Dead (SIGKILLed / deadline-killed) owner: its EXIT trap never ran, so owner.pid is still in the
  # lock dir and a bare rmdir always fails. That wedged autostage for hours ("another
  # variant-autostage owns ...; no-op" with no live owner). Reclaim by atomic rename so only one
  # contender wins, then clear the dead owner's files.
  stale="$LOCKDIR.stale.$$"
  if mv "$LOCKDIR" "$stale" 2>/dev/null; then
    moved_pid="$(cat "$stale/owner.pid" 2>/dev/null || true)"
    if [[ -n "$moved_pid" && "$moved_pid" != "$owner_pid" ]] && kill -0 "$moved_pid" 2>/dev/null; then
      # A live contender reclaimed it between our check and our rename: hand it back.
      mv "$stale" "$LOCKDIR" 2>/dev/null || true
      log "another variant-autostage owns $LOCKDIR pid=$moved_pid; no-op."
      exit 0
    fi
    rm -f "$stale/owner.pid" 2>/dev/null
    rmdir "$stale" 2>/dev/null || true
  fi
  if mkdir "$LOCKDIR" 2>/dev/null; then
    log "removed stale variant-autostage lock $LOCKDIR dead_pid=${owner_pid:-none}."
  else
    log "another variant-autostage owns $LOCKDIR; no-op."
    exit 0
  fi
fi
printf '%s\n' "$$" > "$LOCKDIR/owner.pid" 2>/dev/null || true
# --- autostage-lock-acquire end
trap 'rm -f "$LOCKDIR/owner.pid" 2>/dev/null; rmdir "$LOCKDIR" 2>/dev/null' EXIT

now="$(date +%s)"
last="$(cat "$LAST" 2>/dev/null || echo 0)"
# Older deployments wrote LAST without outcome. Treat that as warning state once
# so unresolved producer work uses the short retry cooldown after upgrade.
last_status="$(cat "$LAST_STATUS" 2>/dev/null || echo legacy-warn)"
case "$FAILURE_COOLDOWN_SEC" in
  ''|*[!0-9]*) FAILURE_COOLDOWN_SEC=900 ;;
esac
cooldown_floor="$COOLDOWN_SEC"
if [ "$last_status" != "ok" ]; then
  cooldown_floor="$FAILURE_COOLDOWN_SEC"
fi
if [ "$FORCE" != "1" ] && [ "$last" -gt 0 ] && [ $((now - last)) -lt "$cooldown_floor" ]; then
  log "cooldown active: last=${last} age=$((now - last))s floor=${cooldown_floor}s status=${last_status}; no-op."
  exit 0
fi

run_step() {
  local name="$1"
  shift
  if [ "$DRY_RUN" = "1" ]; then
    log "DRY-RUN: $name $*"
    return 0
  fi
  log "RUN: $name"
  if "$@" >> "$LOG" 2>&1; then
    log "OK: $name"
    return 0
  else
    local rc=$?
    log "WARN: $name exited $rc"
    return "$rc"
  fi
}

run_refresh_step() {
  local name="$1"
  shift
  case "${REFRESH_MAX_SECONDS:-}" in
    ''|*[!0-9]*|0)
      run_step "$name" "$@"
      return $?
      ;;
  esac
  if [ -x "$ROOT/scripts/bounded-command.sh" ]; then
    run_step "$name" "$ROOT/scripts/bounded-command.sh" --deadline "$REFRESH_MAX_SECONDS" -- "$@"
    return $?
  fi
  run_step "$name" "$@"
}

run_full_installer_step() {
  local name="$1"
  shift
  case "${FULL_INSTALLER_MAX_SECONDS:-}" in
    ''|*[!0-9]*|0)
      run_step "$name" "$@"
      return $?
      ;;
  esac
  local outer_deadline=$((FULL_INSTALLER_MAX_SECONDS + 60))
  if [ -x "$ROOT/scripts/bounded-command.sh" ]; then
    run_step "$name" env APPLEWORM_FULL_INSTALLER_FETCH_TIMEOUT_SEC="$FULL_INSTALLER_MAX_SECONDS" "$ROOT/scripts/bounded-command.sh" --deadline "$outer_deadline" -- "$@"
    return $?
  fi
  run_step "$name" env APPLEWORM_FULL_INSTALLER_FETCH_TIMEOUT_SEC="$FULL_INSTALLER_MAX_SECONDS" "$@"
}

record_guard_issue() {
  local detail="$1"
  if ! appleworm_mem_bin_ready "$ROOT/bin/appleworm-mem"; then
    return 0
  fi
  "$ROOT/bin/appleworm-mem" feedback issue \
    -source pipeline \
    -severity FAIL \
    -label "variant artifact guard incomplete" \
    -fingerprint "variant-artifact-guard:incomplete" \
    -resolution-key "pipeline:variant-artifact-guard" \
    -detail "$detail" \
    -context "variant autostage completed but latest-five dyld/kernel/diff inputs are still missing; hunter must not treat the variant lane as healthy" \
    -evidence "work/variant-autostage-guard.json" \
    -reproduce "node runner/pipeline-metrics.mjs --json > /tmp/appleworm-pipeline.json && node scripts/variant-artifact-guard.mjs --metrics /tmp/appleworm-pipeline.json" \
    -resolver "stage missing platform IPSWs/kernelcaches and run variant-refresh until guard report ok=true" \
    -verify "node runner/pipeline-metrics.mjs --json > /tmp/appleworm-pipeline.json && node scripts/variant-artifact-guard.mjs --metrics /tmp/appleworm-pipeline.json" \
    >> "$LOG" 2>&1 || true
}

record_guard_resolution() {
  if ! appleworm_mem_bin_ready "$ROOT/bin/appleworm-mem"; then
    return 0
  fi
  local source_rev target_build artifact_sha provenance action_output action_id
  source_rev="$(git rev-parse HEAD 2>/dev/null || echo UNKNOWN)"
  target_build="$(sw_vers -buildVersion 2>/dev/null || echo UNKNOWN)"
  artifact_sha="$(shasum -a 256 "$ROOT/work/variant-autostage-guard.json" 2>/dev/null | awk '{print $1}')"
  provenance="source_rev=${source_rev};target_build=${target_build};input_sha256=NONE"
  if ! action_output="$("$ROOT/bin/appleworm-mem" feedback action \
      -lead "variant-artifact-guard" \
      -action-type verify \
      -boundary "APPLEWORM variant producer completeness" \
      -target "scripts/variant-artifact-guard.mjs" \
      -input "latest pipeline metrics after variant-autostage" \
      -cheap-filter "variant autostage completed and guard report exists" \
      -oracle "scripts/variant-artifact-guard.mjs" \
      -expected-artifact "work/variant-autostage-guard.json" \
      -provenance "${provenance};artifact_sha256=PENDING" \
      -stop-rule "resolve pipeline:variant-artifact-guard only when ok=true across latest-five macOS/iOS/iPadOS dyld/kernel/diff inputs" \
      -loop-kind proactive \
      -loop-trigger schedule \
      -progress-marker "work/variant-autostage-guard.json ok=true artifact hash recorded for latest-five variant inputs" 2>&1)"; then
    printf '%s\n' "$action_output" >> "$LOG"
    return 0
  fi
  printf '%s\n' "$action_output" >> "$LOG"
  action_id="$(printf '%s\n' "$action_output" | awk -F'id=' '/recorded feedback action id=/{print $2; exit}')"
  if [ -z "$action_id" ]; then
    log "WARN: variant artifact guard feedback action returned no id; skipping resolution observation"
    return 0
  fi
  "$ROOT/bin/appleworm-mem" feedback observation \
    -id "$action_id" \
    -lead "variant-artifact-guard" \
    -outcome runnable \
    -failure-class none \
    -next-action extend \
    -oracle "scripts/variant-artifact-guard.mjs" \
    -oracle-result "variant artifact guard ok=true for latest-five macOS/iOS/iPadOS dyld/kernel/diff inputs" \
    -artifact "work/variant-autostage-guard.json" \
    -provenance "${provenance};artifact_sha256=${artifact_sha:-UNKNOWN}" \
    -memory-write "appleworm-mem intervene -tier loop -scope variant-artifact-guard -change 'resolved structured feedback issue pipeline:variant-artifact-guard'" \
    -resolution-key "pipeline:variant-artifact-guard" \
    -resolved-by "scripts/variant-artifact-guard.mjs" \
    >> "$LOG" 2>&1 || true
}

status=0
log "START: variant autostage pass."
if [ "$DRY_RUN" = "1" ]; then
  log "DRY-RUN: no staging commands, artifact guard, or last-run marker will be written."
fi

# Typed apple-CVE variant demand becomes a stageable manifest row BEFORE staging runs, so a
# fix window below the curated manifest floor enters the producer work list on its own. Prior
# to this the only route was a prose maintenance request that no producer could consume.
for platform in "${ALL_PLATFORMS[@]}"; do
  run_step "${platform}-variant-demand-stage" bash "$ROOT/scripts/variant-demand-stage.sh" --platform "$platform" || status=1
done

# Reclaim redundant caches for every platform before any stager evaluates the
# shared host disk floor. Per-platform retention inside the staging loop left
# macOS blocked while a later iOS retention pass could free enough space.
for platform in "${ALL_PLATFORMS[@]}"; do
  run_step "${platform}-cache-retention" python3 "$ROOT/scripts/variant-cache-maintenance.py" --retain --platforms "${platform}" || status=1
done

for platform in "${ALL_PLATFORMS[@]}"; do
  # Discover + admit the newest Apple BETA train into the manifest BEFORE staging, so a
  # fresh beta (e.g. macOS 27.2 seed 26B5101f) that no advisory/demand row ever named
  # still enters the stage+diff pipeline on its own. Every downstream producer already
  # handles beta builds; only this discovery step was missing. macOS only for now:
  # scripts/appledb-resolve-ipsw.py (the shared persist producer) is macOS scoped.
  if [ "$platform" = "macos" ]; then
    run_step "${platform}-variant-beta-autoadmit" python3 "$ROOT/scripts/variant-beta-autoadmit.py" --platform "$platform" || status=1
  fi
  run_step "${platform}-variant-stage" env APPLEWORM_VARIANT_TARGET_LIMIT="$AUTOSTAGE_TARGET_LIMIT" bash "$ROOT/scripts/variant-stage.sh" --platform "$platform" || status=1
  # Kernel extraction from already-staged restore IPSWs is the unlock for raw-IPSW
  # retention, so run it before the long userspace refresh phase can spend the
  # disk headroom it needs.
  run_step "${platform}-kernel-stage" bash "$ROOT/scripts/variant-kernel-stage.sh" --platform "$platform" || status=1
  run_step "${platform}-cache-retention-post-kernel" python3 "$ROOT/scripts/variant-cache-maintenance.py" --retain --platforms "${platform}" || status=1
  run_step "${platform}-kernel-diff" python3 "$ROOT/scripts/variant-kernel-diff.py" --platform "$platform" || status=1
done

# Catalog-served security-only macOS trains are typed into the same manifest with
# source_type=full-installer. They are not restore IPSWs, but they are still
# prerequisite inputs for variant demand. Run this bounded lane before long
# refresh work so mobile diff refresh cannot starve demanded macOS security builds
# behind the autostage lock.
FULL_INSTALLER_MIN_FREE_GB="${APPLEWORM_FULL_INSTALLER_STAGE_MIN_FREE_GB:-${APPLEWORM_MACOS_STAGE_MIN_FREE_GB:-50}}"
run_step "macos-cache-retention-pre-full-installer" python3 "$ROOT/scripts/variant-cache-maintenance.py" \
  --retain --platforms macos --pressure-prune-gb "$FULL_INSTALLER_MIN_FREE_GB" || status=1
full_installer_started="$(date +%s)"
full_installer_rc=0
run_full_installer_step "macos-full-installer-stage" "$ROOT/bin/appleworm-mem" variant-full-installer-stage --platform macos || full_installer_rc=1
# The stage's own requirement (floor + package scratch) can exceed the base floor retention just
# honored; when it reports a fresh disk-floor block, prune to ITS floor and retry once.
full_installer_floor_retry "$full_installer_started" "$FULL_INSTALLER_MIN_FREE_GB" "$full_installer_rc" || status=1

# Materialization, unlike raw-IPSW staging, can occupy the lock for hours. Let
# current typed demand choose which platform receives that time first. Preserve
# the staging order for equal priorities and when the demand probe is unavailable.
REFRESH_PLATFORMS=()
while IFS= read -r platform; do
  [ -n "$platform" ] && REFRESH_PLATFORMS+=("$platform")
done < <("$ROOT/bin/appleworm-mem" apple-cves variant-demand -json 2>/dev/null | \
  python3 -c 'import json, sys
platforms = sys.argv[1:]
try:
    rows = json.load(sys.stdin)["missing_builds"]
    priority = {platform: 0 for platform in platforms}
    for row in rows:
        platform = row.get("platform")
        if platform in priority:
            priority[platform] = max(priority[platform], int(row.get("max_priority") or 0))
    print("\n".join(sorted(platforms, key=lambda platform: -priority[platform])))
except (ValueError, KeyError, TypeError):
    print("\n".join(platforms))' "${ALL_PLATFORMS[@]}")
if [ "${#REFRESH_PLATFORMS[@]}" -ne "${#ALL_PLATFORMS[@]}" ]; then
  REFRESH_PLATFORMS=("${ALL_PLATFORMS[@]}")
fi
log "REFRESH_ORDER: ${REFRESH_PLATFORMS[*]}"
for platform in "${REFRESH_PLATFORMS[@]}"; do
  run_refresh_step "${platform}-variant-refresh" env APPLEWORM_VARIANT_TARGET_LIMIT="$AUTOSTAGE_TARGET_LIMIT" bash "$ROOT/scripts/variant-refresh.sh" --platform "$platform" || status=1
  run_step "${platform}-cache-retention-post-refresh" python3 "$ROOT/scripts/variant-cache-maintenance.py" --retain --platforms "${platform}" || status=1
  run_step "${platform}-cache-dedupe" python3 "$ROOT/scripts/variant-cache-maintenance.py" --dedupe --platforms "${platform}" || status=1
  run_step "${platform}-transactional-rollback-leads" python3 "$ROOT/scripts/variant-transactional-rollback-leads.py" --platform "$platform" || status=1
  # Firmware-derived lead generation: replay BootROM patterns and scan static firmware
  # for hardcoded keys/certs/trust roots. These are gated by available SecureROM dumps
  # and disk headroom; they abort gracefully when preconditions are missing.
  run_step "${platform}-bootrom-pattern-replay" bash "$ROOT/scripts/variant-bootrom-pattern-replay.sh" --platform "$platform" || status=1
  run_step "${platform}-bootrom-dfu-state-leads" bash "$ROOT/scripts/variant-bootrom-dfu-state-leads.sh" --platform "$platform" || status=1
  run_step "${platform}-firmware-static-leads" bash "$ROOT/scripts/variant-firmware-static-leads.sh" --platform "$platform" || status=1
  # GameKit XPC path-traversal static-audit: scan GameKit* frameworks for XPC
  # handlers that validate ../ on read/load but not on write/delete/cache.
  # Skips gracefully when the dyld cache for the platform is not staged.
  run_step "${platform}-gamekit-xpc-path-traversal" bash "$ROOT/scripts/variant-gamekit-xpc-path-traversal.sh" --platform "$platform" || status=1

  # Auto-map any unmapped cross-platform CVEs for this platform to concrete macOS
  # targets. This is deterministic (component -> binary path) and runs after caches
  # are staged so the mapped rows can immediately enter the variant-diff queue.
  run_step "${platform}-auto-map" bash "$ROOT/scripts/apple-cves-auto-map.sh" --platform "$platform" || status=1
done

# Re-run stored PoCs for submitted/CVE leads against the current host build.
# This is intentionally best-effort: a missing PoC/trigger logs a skip rather than
# failing the whole autostage pass.
if [ "$DRY_RUN" != "1" ]; then
  current_build="$(sw_vers -buildVersion 2>/dev/null || true)"
  if [ -n "$current_build" ]; then
    run_step "regression-replay" bash "$ROOT/scripts/regression-replay.sh" --build "$current_build" --platform macos || true
  fi
fi

if [ "$DRY_RUN" = "1" ]; then
  log "DONE: variant autostage dry-run."
  exit 0
fi

metrics_tmp="$ROOT/work/variant-autostage-metrics.$$"
if node "$ROOT/runner/pipeline-metrics.mjs" --json > "$metrics_tmp"; then
  guard_report="$ROOT/work/variant-autostage-guard.json"
  if node "$ROOT/scripts/variant-artifact-guard.mjs" \
      --metrics "$metrics_tmp" \
      --report "$guard_report" \
      --marker-root "$ROOT/work" \
      --overall-marker "$MARKER" >> "$LOG" 2>&1; then
    log "MARKER: variant artifact guard complete; overall=$MARKER present"
    record_guard_resolution
  else
    status=1
    log "ERROR: variant artifact guard incomplete; report=work/variant-autostage-guard.json; overall=$MARKER absent"
    record_guard_issue "one or more platform artifact checks failed after autostage; see work/variant-autostage-guard.json"
  fi
else
  log "WARN: pipeline metrics failed after autostage."
  status=1
fi
rm -f "$metrics_tmp"

if [ "$status" -eq 0 ]; then
  log "DONE: variant autostage pass."
  printf '%s\n' ok > "$LAST_STATUS"
else
  log "DONE: variant autostage pass with warnings."
  printf '%s\n' warn > "$LAST_STATUS"
fi
now="$(date +%s)"
printf '%s\n' "$now" > "$LAST"
exit 0
