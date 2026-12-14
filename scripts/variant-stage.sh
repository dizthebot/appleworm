#!/bin/bash
# Stage the current last-five IPSWs for APPLEWORM variant diffing.
# Supports macOS, iOS, and iPadOS. Downloads are network/disk heavy, so this
# is intentionally separate from variant-refresh.sh (RAM/dyld heavy).

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
. "$ROOT/scripts/dyld-cache-lib.sh"
. "$ROOT/scripts/stage-download-headroom-lib.sh"

PLATFORM="macos"
TARGET_LIMIT="${APPLEWORM_VARIANT_TARGET_LIMIT:-5}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --platform)
      shift
      PLATFORM="${1:-macos}"
      shift
      ;;
    --platform=*)
      PLATFORM="${1#*=}"
      shift
      ;;
    -p)
      shift
      PLATFORM="${1:-macos}"
      shift
      ;;
    -p=*)
      PLATFORM="${1#*=}"
      shift
      ;;
    --limit)
      shift
      TARGET_LIMIT="${1:-}"
      shift
      ;;
    --limit=*)
      TARGET_LIMIT="${1#*=}"
      shift
      ;;
    *) shift ;;
  esac
done

case "$TARGET_LIMIT" in
  ''|*[!0-9]*)
    echo "ERROR: target limit must be a non-negative integer, got '${TARGET_LIMIT}'" >&2
    exit 2
    ;;
esac

PLATFORM_DIR="$ROOT/data/intel"
LOCKDIR="$ROOT/work/${PLATFORM}-variant-stage.lock"
LOG="$ROOT/logs/${PLATFORM}-variant-stage.log"
TARGET_LINES_FILE=""
BLOCKED_FILE=""

configure_platform() {
  case "$PLATFORM" in
    macos)
      TARGETS="$PLATFORM_DIR/macos_variant_targets.json"
      DEST_ROOT="${APPLEWORM_MACOS_IPSW_ROOT:-$HOME/ipsw-macos}"
      MIN_FREE_DISK_GB="${APPLEWORM_MACOS_STAGE_MIN_FREE_GB:-50}"
      HOST_CACHE="/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
      LIVE_BUILD="$(sw_vers -buildVersion 2>/dev/null || true)"
      DOWNLOAD_ARGS=("--macos")
      WORK_DIR="$ROOT/work/variant-diff"
      # macOS can reuse other macOS restore IPSWs staged under alternate roots.
      IPSW_FALLBACK_ROOTS=("$HOME"/ipsw-macos*)
      ;;
    ios)
      TARGETS="$PLATFORM_DIR/ios_variant_targets.json"
      DEST_ROOT="${APPLEWORM_IOS_IPSW_ROOT:-$HOME/ipsw-ios}"
      # Mobile restore IPSWs have the same download/extraction headroom class.
      # Keep one shared default so iOS cannot remain permanently deferred while
      # an equivalent iPadOS build is admitted on the same host.
      MIN_FREE_DISK_GB="${APPLEWORM_IOS_STAGE_MIN_FREE_GB:-${APPLEWORM_MOBILE_STAGE_MIN_FREE_GB:-50}}"
      HOST_CACHE=""
      LIVE_BUILD=""
      DOWNLOAD_ARGS=("--device" "iPhone17,1")
      WORK_DIR="$ROOT/work/variant-diff-ios"
      # iOS diffs must use iPhone IPSWs; cross-platform fallback mislabels leads.
      IPSW_FALLBACK_ROOTS=("$HOME/ipsw-ios")
      ;;
    ipados)
      TARGETS="$PLATFORM_DIR/ipados_variant_targets.json"
      DEST_ROOT="${APPLEWORM_IPADOS_IPSW_ROOT:-$HOME/ipsw-ipados}"
      # iPadOS IPSWs are ~10 GB; 100 GB leaves room for extraction + refresh while
      # still avoiding a runaway download when disk is genuinely tight.
      MIN_FREE_DISK_GB="${APPLEWORM_IPADOS_STAGE_MIN_FREE_GB:-${APPLEWORM_MOBILE_STAGE_MIN_FREE_GB:-50}}"
      HOST_CACHE=""
      LIVE_BUILD=""
      DOWNLOAD_ARGS=("--device" "iPad16,6")
      WORK_DIR="$ROOT/work/variant-diff-ipados"
      # iPadOS diffs must use iPad IPSWs; cross-platform fallback mislabels leads.
      IPSW_FALLBACK_ROOTS=("$HOME/ipsw-ipados")
      ;;
    *)
      echo "ERROR: unknown platform '$PLATFORM'; expected macos|ios|ipados" >&2
      exit 2
      ;;
  esac
}
configure_platform

mkdir -p "$DEST_ROOT" "$ROOT/work" "$ROOT/logs"

log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*"; }

kernel_root_for_platform() {
  case "$PLATFORM" in
    macos) printf '%s\n' "${APPLEWORM_MACOS_KERNEL_ROOT:-$ROOT/work/variant-kernel}" ;;
    ios) printf '%s\n' "${APPLEWORM_IOS_KERNEL_ROOT:-$ROOT/work/variant-kernel-ios}" ;;
    ipados) printf '%s\n' "${APPLEWORM_IPADOS_KERNEL_ROOT:-$ROOT/work/variant-kernel-ipados}" ;;
    *) return 1 ;;
  esac
}

kernelcache_candidate_name() {
  case "$1" in
    kernel.live|*.kc|kernelcache.release*) return 0 ;;
    *) return 1 ;;
  esac
}

kernelcache_matches_platform() {
  local candidate="$1"
  local build="$2"
  local kernel_root rel
  kernel_root="$(kernel_root_for_platform)" || return 1
  case "$candidate" in
    "$kernel_root/$build"/*) rel="${candidate#"$kernel_root/$build/"}" ;;
    *) rel="$(basename "$candidate")" ;;
  esac
  case "$PLATFORM" in
    macos)
      case "$rel" in *iPhone*|*iPad*) return 1 ;; esac
      ;;
    ios)
      case "$rel" in *iPad*) return 1 ;; esac
      ;;
    ipados)
      case "$rel" in *iPhone*) return 1 ;; esac
      ;;
  esac
  return 0
}

kernel_file_is_arm64() {
  local type
  type="$(file -bL "$1" 2>/dev/null || true)"
  printf '%s\n' "$type" | grep -Eqi 'Mach-O 64-bit' || return 1
  printf '%s\n' "$type" | grep -Eqi '(^|[^A-Za-z0-9_])arm64e?([^A-Za-z0-9_]|$)'
}

variant_kernelcache_is_durable() {
  local build="$1"
  local kernel_root dir candidate name
  kernel_root="$(kernel_root_for_platform)" || return 1
  dir="$kernel_root/$build"
  [ -d "$dir" ] || return 1
  while IFS= read -r candidate; do
    name="$(basename "$candidate")"
    kernelcache_candidate_name "$name" || continue
    kernelcache_matches_platform "$candidate" "$build" || continue
    kernel_file_is_arm64 "$candidate" || continue
    return 0
  done < <(find "$dir" \( -type f -o -type l \) -print 2>/dev/null)
  return 1
}

cleanup() {
  [ -n "$TARGET_LINES_FILE" ] && rm -f "$TARGET_LINES_FILE"
  [ -n "$BLOCKED_FILE" ] && rm -f "$BLOCKED_FILE"
  appleworm_release_ipsw_heavy "$ROOT"
  if [ -f "$LOCKDIR/owner.pid" ] && [ "$(cat "$LOCKDIR/owner.pid" 2>/dev/null)" = "$$" ]; then
    rm -f "$LOCKDIR/owner.pid"
    rmdir "$LOCKDIR" 2>/dev/null || true
  fi
}

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  lock_owner="$(cat "$LOCKDIR/owner.pid" 2>/dev/null || true)"
  if [ -n "$lock_owner" ] && kill -0 "$lock_owner" 2>/dev/null; then
    log "another ${PLATFORM}-variant-stage holds $LOCKDIR (pid=$lock_owner); no-op."
    exit 0
  fi
  log "reclaiming stale ${PLATFORM}-variant-stage lock $LOCKDIR (owner=${lock_owner:-missing})."
  rm -f "$LOCKDIR/owner.pid"
  if ! rmdir "$LOCKDIR" 2>/dev/null || ! mkdir "$LOCKDIR" 2>/dev/null; then
    log "another ${PLATFORM}-variant-stage acquired $LOCKDIR during stale-lock recovery; no-op."
    exit 0
  fi
fi
printf '%s\n' "$$" > "$LOCKDIR/owner.pid"
trap cleanup EXIT

if [ ! -s "$TARGETS" ]; then
  log "ABORT: missing $TARGETS"
  exit 1
fi

# A host resource floor is a real constraint, but a floor must never be able to report the pass
# as SUCCESSFUL. Root cause this closes: this gate used to `exit 0`, so every blocked pass was
# logged by scripts/variant-autostage.sh as `OK: <platform>-variant-stage` while nothing staged
# (199 consecutive macOS aborts, 2026-07-23 -> 2026-09-10). Downstream consumers then
# mis-attributed the stall: typed variant demand re-admitted the same builds forever, the
# kernelcache lane reported "no staged IPSW", and the open escalations blamed a missing manifest
# row that already existed. Blocking is now (1) non-fatal to the reconcile half of the pass,
# (2) typed into work/variant-stage-blocked-<platform>.json with the exact builds and deficit,
# and (3) reported with a non-zero exit so run_step records WARN instead of OK.
free_disk_gb() { df -g /System/Volumes/Data | tail -1 | awk '{print $4}'; }
mark_blocked() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$BLOCKED_FILE"; }
# Optional $1 is the GB the caller is about to download: the reclaim target becomes floor + that
# size, so a pass that would pass the bare floor but sink below it mid-download still reclaims.
reclaim_disk_floor_once() {
  local reserve="${1:-0}" target
  target="$(stage_download_required_gb "$reserve" "$MIN_FREE_DISK_GB")"
  [ "${DISK_RECLAIM_ATTEMPTED:-0}" = 0 ] || return 0
  FREE_GB="$(free_disk_gb)"
  [ "${FREE_GB:-0}" -lt "$target" ] || return 0
  DISK_RECLAIM_ATTEMPTED=1
  if [ ! -f "$ROOT/scripts/variant-cache-maintenance.py" ]; then
    log "WARN: variant-cache-maintenance.py missing; cannot pressure-prune before ${PLATFORM} disk-floor check."
    return 0
  fi
  log "RECLAIM: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB + ${reserve}GB download; pressure-pruning non-staged variant caches before deferring."
  if python3 "$ROOT/scripts/variant-cache-maintenance.py" --pressure-prune-gb "$target" --platforms macos,ios,ipados >> "$LOG" 2>&1; then
    local free_after
    free_after="$(free_disk_gb)"
    log "RECLAIM: pressure-prune free ${FREE_GB}GB -> ${free_after:-0}GB (target ${target}GB = floor ${MIN_FREE_DISK_GB}GB + 2x download ${reserve}GB)."
  else
    local rc="$?"
    log "WARN: pressure-prune before ${PLATFORM} staging failed rc=$rc; continuing with disk-floor check."
  fi
}

DISK_BLOCKED=0
DISK_RECLAIM_ATTEMPTED=0
PRESSURE_BLOCKED=0
BLOCKED_FILE="$ROOT/work/${PLATFORM}-variant-stage-blocked.$$"
BLOCKED_MARKER="$ROOT/work/variant-stage-blocked-${PLATFORM}.json"
: > "$BLOCKED_FILE"

reclaim_disk_floor_once
FREE_GB="$(free_disk_gb)"
if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
  DISK_BLOCKED=1
  log "BLOCKED: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB; no download starts this pass, reconciling already-staged rows."
fi

TARGET_LINES_FILE="$ROOT/work/${PLATFORM}-variant-target-lines.$$"
if ! python3 - "$TARGETS" "$TARGET_LIMIT" "$PLATFORM" "$ROOT" > "$TARGET_LINES_FILE" <<'PY'
import json, os, subprocess, sys

targets_path, limit_s, platform, root = sys.argv[1:5]
rows = json.load(open(targets_path))
limit = int(limit_s)
if limit <= 0 or limit > len(rows):
    limit = len(rows)

restore_demand = {}
if platform == "macos":
    report = None
    demand_path = os.environ.get("APPLEWORM_VARIANT_DEMAND_JSON", "").strip()
    try:
        if demand_path:
            report = json.load(open(demand_path))
        else:
            mem = os.path.join(root, "bin", "appleworm-mem")
            if os.path.exists(mem):
                out = subprocess.check_output(
                    [mem, "apple-cves", "variant-demand", "-json"],
                    cwd=root,
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=120,
                )
                report = json.loads(out)
    except Exception:
        report = None
    if isinstance(report, dict):
        for item in report.get("missing_builds") or []:
            if not isinstance(item, dict):
                continue
            build = str(item.get("build") or "").strip()
            source_kind = str(item.get("source_kind") or "ipsw").strip().lower()
            if not build or source_kind in {"full-installer", "installassistant", "install-assistant"}:
                continue
            prev = restore_demand.get(build, {"rows": 0, "max_priority": 0})
            try:
                item_rows = int(item.get("rows") or 0)
            except Exception:
                item_rows = 0
            try:
                item_priority = float(item.get("max_priority") or 0)
            except Exception:
                item_priority = 0
            restore_demand[build] = {
                "rows": max(prev["rows"], item_rows),
                "max_priority": max(prev["max_priority"], item_priority),
            }

def source_type(row):
    return str(row.get("source_type") or "ipsw").strip().lower()

def sort_key(index_row):
    index, row = index_row
    build = str(row.get("build") or "").strip()
    demand = restore_demand.get(build)
    is_restore = source_type(row) not in {"full-installer", "installassistant", "install-assistant"}
    if demand and is_restore:
        return (0, -demand["max_priority"], -demand["rows"], index)
    return (1, 0, 0, index)

# A bounded/default pass is the latest-coverage producer. Demand can reorder the
# bounded window, but it must not pull historical rows into that window and leave
# the current pair permanently missing. Use APPLEWORM_VARIANT_TARGET_LIMIT=0 for the
# broader demand/autostage pass.
for _, row in sorted(list(enumerate(rows))[:limit], key=sort_key):
    print(f"{row.get('version','')}\t{row.get('build','')}\t{row.get('source_type') or 'ipsw'}\t{row.get('ipsw_url','')}\t{row.get('device','')}")
PY
then
  log "ERROR: failed parse $TARGETS"
  exit 1
fi

STAGE_FAILURES=0
while IFS=$'\t' read -r version build source_type url device; do
  [ -n "$version" ] || continue
  [ -n "$build" ] || continue
  if [ "$PLATFORM" = "macos" ]; then
    IPSW_GLOB="UniversalMac_${version}_${build}_Restore.ipsw"
  else
    IPSW_GLOB="*_${version}_${build}_Restore.ipsw"
  fi
  if [ "$PLATFORM" = "macos" ] && [ "$build" = "$LIVE_BUILD" ] && appleworm_dyld_cache_looks_complete "$HOST_CACHE"; then
    log "OK: ${version} (${build}) uses live dyld cache $HOST_CACHE"
    continue
  fi
  out="$DEST_ROOT/$version"
  mkdir -p "$out"
  existing=""
  for base in "$DEST_ROOT" "$DEST_ROOT/$version" "$DEST_ROOT/$build" "${IPSW_FALLBACK_ROOTS[@]}"; do
    [ -e "$base" ] || continue
    # shellcheck disable=SC2086
    for candidate in "$base"/$IPSW_GLOB; do
      [ -f "$candidate" ] || continue
      existing="$candidate"
      break 2
    done
  done
  if [ -n "$existing" ]; then
    log "OK: ${version} (${build}) already staged at $existing"
    continue
  fi
  # If the diff work dir already holds an extracted dyld cache for this build,
  # the IPSW is not needed anymore only when the standalone component tree also
  # exists. App/tool CVE carriers live outside the dyld cache; skipping the IPSW
  # with an empty components tree makes scoped standalone diffs return `[]`.
  if [ -n "$WORK_DIR" ]; then
    extracted="$(appleworm_find_complete_extracted_dyld_cache "$WORK_DIR" "$build" || true)"
    if [ -n "$extracted" ]; then
      extracted="$(dirname "$extracted")"
      if appleworm_component_tree_looks_staged "$extracted/components" any; then
        if ! variant_kernelcache_is_durable "$build"; then
          log "NEEDS_KERNELCACHE: ${PLATFORM} ${version} (${build}) dyld/components already extracted at $extracted but platform-valid kernelcache is absent; staging IPSW for kernel extraction."
        else
          log "OK: ${version} (${build}) already extracted at $extracted"
          continue
        fi
      else
        log "NEEDS_COMPONENTS: ${version} (${build}) dyld cache exists at $extracted but standalone component tree is empty; staging IPSW for component extraction."
      fi
    fi
  fi
  if [ "$source_type" = "full-installer" ]; then
    log "SKIP_FULL_INSTALLER: ${PLATFORM} ${version} (${build}) is catalog-served; owned by appleworm-mem variant-full-installer-stage, not restore-IPSW staging."
    continue
  fi
  if [ "$DISK_BLOCKED" != 1 ]; then
    reclaim_disk_floor_once
    FREE_GB="$(free_disk_gb)"
    if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
      DISK_BLOCKED=1
    fi
  fi
  if [ "$DISK_BLOCKED" = 1 ]; then
    # Never start a download below the floor, but keep walking the manifest: a later row may be
    # already staged or already extracted, and that reconcile costs no disk.
    mark_blocked "$version" "$build" "disk-floor"
    log "DEFER: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB before ${version}."
    continue
  fi
  # The floor must survive the download itself, not just hold before it starts: reserve this
  # row's expected size (HEAD size of its own URL, env estimate only if the HEAD fails).
  # Per row, not sticky: a later, smaller row may still fit. A floor of 0 disables the gate.
  if [ "$MIN_FREE_DISK_GB" -gt 0 ]; then
    filename="${url##*/}"
    partial_path=""
    [ -z "$url" ] || partial_path="$out/$filename.partial"
    read -r EXPECTED_GB EXPECTED_SRC <<< "$(stage_download_expected "$url" "$PLATFORM" "$partial_path")"
    FREE_GB="$(free_disk_gb)"
    if ! stage_download_headroom_ok "${FREE_GB:-0}" "$EXPECTED_GB" "$MIN_FREE_DISK_GB"; then
      reclaim_disk_floor_once "$EXPECTED_GB"
      FREE_GB="$(free_disk_gb)"
    fi
    if ! stage_download_headroom_ok "${FREE_GB:-0}" "$EXPECTED_GB" "$MIN_FREE_DISK_GB"; then
      mark_blocked "$version" "$build" "disk-floor"
      log "DEFER: free ${FREE_GB}GB - expected ${EXPECTED_GB}GB (+${EXPECTED_GB}GB extraction scratch) below disk floor ${MIN_FREE_DISK_GB}GB before ${version} (${build}) (need $(stage_download_required_gb "$EXPECTED_GB" "$MIN_FREE_DISK_GB")GB). size=${EXPECTED_SRC}."
      continue
    fi
  fi
  log "DOWNLOAD: ${PLATFORM} ${version} (${build}) device=${device:-unknown} -> $out"
  if [ "$PRESSURE_BLOCKED" = 1 ]; then
    mark_blocked "$version" "$build" "memory-pressure"
    log "DEFER: memory pressure already deferred this pass; ${version} (${build}) not downloaded."
    continue
  fi
  if ! appleworm_prepare_ipsw_heavy "$ROOT" "${PLATFORM} ${version} (${build}) download"; then
    PRESSURE_BLOCKED=1
    mark_blocked "$version" "$build" "memory-pressure"
    continue
  fi
  # The manifest row already carries the exact CDN URL for THIS build, so download that.
  # Root cause this closes (the same one scripts/tart-restore-stage.sh already fixed for the
  # Tart lane): this loop parsed ipsw_url and then discarded it, resolving through
  # `ipsw download ipsw --version` instead. That API 404s on every seed build, and a version
  # string cannot pick between the several rows that share it (27.0 carries 26A5388g,
  # 26A5416b, 26A5421a, 26A5425a), so a version-level download can never stage the requested
  # BUILD. Nothing here is hardcoded: the URL and the filename both come from the row.
  staged_ok=0
  if [ -n "$url" ]; then
    filename="${url##*/}"
    # shellcheck disable=SC2254
    case "$filename" in
      $IPSW_GLOB) ;;
      *)
        log "ERROR: ipsw download failed for ${PLATFORM} ${version} (${build}); manifest ipsw_url basename ${filename:-<empty>} does not name build ${build}"
        STAGE_FAILURES=$((STAGE_FAILURES + 1))
        continue
        ;;
    esac
    if curl -fL --retry 5 --retry-delay 15 --retry-connrefused -C - -o "$out/$filename.partial" "$url" >> "$LOG" 2>&1; then
      # curl exits 0 even when the .partial was unlinked under it (it keeps writing the open
      # inode), so the rename is the real oracle. Without this check every reaped download logged
      # DONE and counted as staged while no IPSW existed on disk.
      if mv "$out/$filename.partial" "$out/$filename"; then
        log "DONE: staged ${PLATFORM} ${version} (${build}) from ${url}"
        staged_ok=1
      else
        log "ERROR: ipsw download for ${PLATFORM} ${version} (${build}) finished but ${out}/${filename}.partial vanished before promotion; not staged"
      fi
    else
      log "ERROR: ipsw download failed for ${PLATFORM} ${version} (${build}) from ${url}; see $LOG"
    fi
  elif (cd "$out" && ipsw download ipsw "${DOWNLOAD_ARGS[@]}" --version "$version" --output "$out" --confirm --resume-all) >> "$LOG" 2>&1; then
    log "DONE: staged ${PLATFORM} ${version} (${build})"
    staged_ok=1
  else
    log "ERROR: ipsw download failed for ${PLATFORM} ${version} (${build}); see $LOG"
  fi
  if [ "$staged_ok" != 1 ]; then
    # Partial-success tolerance (skills/feedback-loop-optimizer/SKILL.md): one unavailable
    # build must not discard the builds that did stage, so keep going and report the failure
    # count at the end instead of aborting the pass on the first row.
    STAGE_FAILURES=$((STAGE_FAILURES + 1))
  fi
done < "$TARGET_LINES_FILE"

BLOCKED_COUNT=0
if [ -s "$BLOCKED_FILE" ]; then
  BLOCKED_COUNT="$(wc -l < "$BLOCKED_FILE" | tr -d ' ')"
fi

if [ "$STAGE_FAILURES" -gt 0 ]; then
  log "DONE: ${PLATFORM} variant staging pass complete with ${STAGE_FAILURES} failed build(s); staged builds preserved."
fi

if [ "${BLOCKED_COUNT:-0}" -gt 0 ]; then
  FREE_GB="$(free_disk_gb)"
  if ! APPLEWORM_BLOCK_LANE="variant-stage" APPLEWORM_BLOCK_PLATFORM="$PLATFORM" APPLEWORM_BLOCK_FREE_GB="${FREE_GB:-0}" \
       APPLEWORM_BLOCK_FLOOR_GB="$MIN_FREE_DISK_GB" APPLEWORM_BLOCK_LOG="$LOG" \
       python3 "$ROOT/scripts/variant_stage_blocked_marker.py" "$BLOCKED_FILE" "$BLOCKED_MARKER"; then
    log "ERROR: failed to write blocked marker $BLOCKED_MARKER"
  fi
  log "BLOCKED: ${PLATFORM} variant staging pass left ${BLOCKED_COUNT} build(s) unstaged on host resources (free ${FREE_GB}GB, floor ${MIN_FREE_DISK_GB}GB); marker $BLOCKED_MARKER"
else
  # The lane recovered: retract the marker so self-audit stops reporting a stale block.
  rm -f "$BLOCKED_MARKER"
fi

if [ "$STAGE_FAILURES" -gt 0 ] || [ "${BLOCKED_COUNT:-0}" -gt 0 ]; then
  exit 1
fi

log "DONE: ${PLATFORM} variant staging pass complete."
