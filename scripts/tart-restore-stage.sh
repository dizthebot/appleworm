#!/bin/bash
# Stage the exact host macOS restore IPSW needed for Tart lab refresh.
#
# This is intentionally narrower than macos-variant-stage.sh: variant diffing can
# use the live dyld cache for the host build, but Tart base refresh requires the
# full UniversalMac restore IPSW.
set -u

cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"
. "$ROOT/scripts/stage-download-headroom-lib.sh"
TARGETS="$ROOT/data/intel/macos_variant_targets.json"
DEST_ROOT="${APPLEWORM_MACOS_IPSW_ROOT:-$HOME/ipsw-macos}"
LOCKDIR="$ROOT/work/tart-restore-stage.lock"
LOG="$ROOT/logs/tart-restore-stage.log"
LAST="$ROOT/work/tart-restore-stage.last"
MIN_FREE_DISK_GB="${APPLEWORM_TART_RESTORE_STAGE_MIN_FREE_GB:-120}"
COOLDOWN_SEC="${APPLEWORM_TART_RESTORE_STAGE_COOLDOWN_SEC:-21600}"
FORCE=0
# Explicit target: stage a NON-host restore train (a pre-fix cve-victim build) instead of
# the live host build. Without this the only reachable train was sw_vers, so every historical
# victim-base request had no producer at all and rotted as prose under
# work/overseer-source-requests/.
TARGET_VERSION=""
TARGET_BUILD=""

while [ $# -gt 0 ]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --version) TARGET_VERSION="${2:-}"; shift 2 ;;
    --version=*) TARGET_VERSION="${1#*=}"; shift ;;
    --build) TARGET_BUILD="${2:-}"; shift 2 ;;
    --build=*) TARGET_BUILD="${1#*=}"; shift ;;
    *) shift ;;
  esac
done

if { [ -n "$TARGET_VERSION" ] && [ -z "$TARGET_BUILD" ]; } || { [ -z "$TARGET_VERSION" ] && [ -n "$TARGET_BUILD" ]; }; then
  echo "usage: $0 [--force] [--version <macos-version> --build <build>]" >&2
  exit 2
fi

mkdir -p "$DEST_ROOT" "$ROOT/work" "$ROOT/logs"

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"
}

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another tart-restore-stage owns $LOCKDIR; no-op."
  exit 0
fi
trap 'rmdir "$LOCKDIR" 2>/dev/null' EXIT

now="$(date +%s)"
last="$(cat "$LAST" 2>/dev/null || echo 0)"
# The cooldown exists to stop the HOST-build refresh loop from re-attempting a 17GB download
# every cycle. It is keyed on one global timestamp, so applying it to an explicitly requested
# train would let an unrelated host-build attempt silently swallow a victim-base request.
if [ -n "$TARGET_BUILD" ]; then
  FORCE=1
fi
if [ "$FORCE" != "1" ] && [ "$last" -gt 0 ] && [ $((now - last)) -lt "$COOLDOWN_SEC" ]; then
  log "cooldown active: last=${last} age=$((now - last))s floor=${COOLDOWN_SEC}s; no-op."
  exit 0
fi
printf '%s\n' "$now" > "$LAST"

if [ ! -s "$TARGETS" ]; then
  log "ABORT: missing $TARGETS"
  exit 1
fi

HOST_VERSION="$(sw_vers -productVersion 2>/dev/null || true)"
HOST_BUILD="$(sw_vers -buildVersion 2>/dev/null || true)"
version="${TARGET_VERSION:-$HOST_VERSION}"
build="${TARGET_BUILD:-$HOST_BUILD}"
# Structured disk-defer signal for consumers (tart-cve-victim-stage): cleared each run,
# written only when THIS run DEFERs on the disk floor, so its presence means a transient
# resource defer, not a durable missing image. Keyed off a file, never log text.
DEFER_MARK="$ROOT/work/.tart-restore-stage-defer-${build}"
rm -f "$DEFER_MARK" 2>/dev/null || true
if [ -z "$version" ] || [ -z "$build" ]; then
  log "ABORT: could not determine target macOS version/build"
  exit 1
fi
if [ -n "$TARGET_BUILD" ]; then
  log "TARGET: explicit restore train ${version} (${build}); host is ${HOST_VERSION:-unknown} (${HOST_BUILD:-unknown})"
fi

filename="UniversalMac_${version}_${build}_Restore.ipsw"
url="$(python3 - "$TARGETS" "$version" "$build" <<'PY'
import json, sys
targets = json.load(open(sys.argv[1]))
version, build = sys.argv[2], sys.argv[3]
for row in targets:
    if row.get("version") == version and row.get("build") == build:
        print(row.get("ipsw_url") or "")
        break
PY
)"

for base in "$DEST_ROOT" "$DEST_ROOT/$version" "$DEST_ROOT/$build" "$HOME"/ipsw* "$HOME"/ipsw*/"$version" "$HOME"/ipsw*/"$build"; do
  [ -e "$base" ] || continue
  candidate="$base/$filename"
  if [ -f "$candidate" ]; then
    log "OK: exact host restore IPSW already staged at $candidate"
    exit 0
  fi
done

sha256=""

# The manifest is curated intel, so it is stale the moment the host takes a build bump.
# Aborting here froze the whole Tart lane once per bump (26A5388g, 26A5416b, 26A5421a),
# because tart-base-refresh has no exact restore IPSW and falls back to a registry base
# that can never satisfy the target-exact doctor gate. Resolve the exact restore URL from
# the AppleDB producer instead of aborting, and persist it so every other manifest
# consumer inherits the row. The build is derived from sw_vers; nothing is hardcoded.
#
# The AppleDB query and the manifest persist used to be inlined here. That made this script
# the only place on the host able to map a macOS version to a restore image, and only ever
# for the HOST build, so every consumer needing a NON-host build (demand-driven variant
# staging for an Apple-CVE fix window) had no route at all. scripts/appledb-resolve-ipsw.py
# is that same logic as a shared producer; calling it keeps one implementation instead of a
# second copy silently drifting out of sync with this one.
if [ -z "$url" ]; then
  log "RESOLVE: ${version} (${build}) has no ipsw_url in $TARGETS; querying AppleDB"
  # The host runs a seed, so the host path asks the beta scope first. An explicitly requested
  # historical victim train is a shipping release; asking the beta scope first for it spends a
  # pointless query and can miss the released image entirely.
  prefer_scope="beta"
  if [ -n "$TARGET_BUILD" ]; then
    prefer_scope="released"
  fi
  if resolved="$(python3 "$ROOT/scripts/appledb-resolve-ipsw.py" \
      --version "$version" --build "$build" \
      --manifest "$TARGETS" --position sorted --prefer "$prefer_scope" 2>>"$LOG")"; then
    url="${resolved%%	*}"
    sha256="${resolved#*	}"
    [ "$sha256" = "$url" ] && sha256=""
    log "RESOLVED: ${version} (${build}) -> ${url}; persisted to $TARGETS"
  else
    log "ERROR: AppleDB publishes no restore image for ${version} (${build})"
  fi
fi

if [ -z "$url" ]; then
  log "ABORT: no IPSW URL for ${version} (${build}) in $TARGETS"
  exit 1
fi

disk_free_gb() {
  df -g /System/Volumes/Data 2>/dev/null | tail -1 | awk '{print $4}'
}

# A build's restore IPSW is redundant once its dyld shared cache is staged COMPLETE
# under work/variant-diff. "Complete" is the same rule dyldCacheLooksComplete applies in
# internal/variantdiff/diff.go: a main cache file plus at least one .01 subcache sibling.
# Deriving it here (instead of trusting a directory's existence) is what stops the reclaim
# from ever deleting the only remaining copy of a build's bytes.
staged_dyld_cache_complete() {
  b="$1"
  for stage in old new; do
    dir="$ROOT/work/variant-diff/$stage/${b}__MacOS"
    [ -d "$dir" ] || continue
    for main in "$dir"/dyld_shared_cache_*; do
      [ -f "$main" ] || continue
      case "$main" in
        *.[0-9][0-9]|*.symbols|*.map) continue ;;
      esac
      for sub in "$main".01; do
        [ -f "$sub" ] && return 0
      done
    done
  done
  return 1
}

# Structural failure this fixes: every host build bump adds a ~22GB
# UniversalMac_<version>_<build>_Restore.ipsw under $DEST_ROOT/$version, and nothing ever
# removed the predecessor, so free disk fell monotonically until the floor became
# permanently unreachable. The lane then DEFERs on every run, tart-base-refresh aborts with
# no exact restore IPSW, and every SIP-on / verify-vm capability gate stays blocked
# (26A5388g -> 26A5416b -> 26A5421a; DEFER logged at 98GB free, then again at 89GB).
# Lowering the floor only postpones the next bump, so the durable fix is to drop the restore
# images whose bytes are already extracted rather than to keep shrinking the safety margin.
#
# Safety is structural, not a hardcoded keep-list:
#   * scope is $DEST_ROOT/$version only, so historical CVE-victim trains staged under other
#     version directories can never be reached by this reclaim;
#   * the host build is excluded by name;
#   * a candidate is removable only when its dyld cache is already staged complete, so the
#     bytes always survive somewhere;
#   * removal is oldest-first and stops the moment the floor is met;
#   * the CDN URL of every removed build stays in $TARGETS, so a removal is re-derivable and
#     the reclaim destroys no provenance.
reclaim_superseded_restore_ipsws() {
  dir="$DEST_ROOT/$version"
  [ -d "$dir" ] || return 0
  listing="$(ls -tr "$dir"/UniversalMac_"${version}"_*_Restore.ipsw 2>/dev/null)"
  [ -n "$listing" ] || return 0
  printf '%s\n' "$listing" | while IFS= read -r cand; do
    [ -f "$cand" ] || continue
    b="${cand##*/UniversalMac_${version}_}"
    b="${b%_Restore.ipsw}"
    [ -n "$b" ] || continue
    if [ "$b" = "$build" ]; then
      continue
    fi
    # The live host's own restore image is never reclaimable, even when this run is staging a
    # DIFFERENT build of the same train. Before explicit targets existed, "$build" was always the
    # host build and this guard was implicit; with a victim train on the same version it is not.
    if [ -n "${HOST_BUILD:-}" ] && [ "$b" = "$HOST_BUILD" ]; then
      log "KEEP: ${version} (${b}) is the live host restore IPSW; never reclaimed"
      continue
    fi
    if ! staged_dyld_cache_complete "$b"; then
      log "KEEP: ${version} (${b}) restore IPSW is the only staged copy of its bytes; no complete work/variant-diff cache"
      continue
    fi
    rm -f "$cand" || continue
    log "RECLAIM: removed superseded ${version} (${b}) restore IPSW $cand; dyld cache already staged complete under work/variant-diff"
    free="$(disk_free_gb)"
    if stage_download_headroom_ok "${free:-0}" "${expected_gb:-0}" "$MIN_FREE_DISK_GB"; then
      log "RECLAIM: free ${free}GB now meets disk floor ${MIN_FREE_DISK_GB}GB plus ${expected_gb:-0}GB download"
      break
    fi
  done
}

# The floor must survive the download itself: reserve the restore image's expected size
# (HEAD size of its own URL, env estimate only if the HEAD fails; bytes already in the
# .partial are not reserved twice). Floor 0 disables the gate and sends no request.
expected_gb=0
expected_src="disabled"
if [ "$MIN_FREE_DISK_GB" -gt 0 ]; then
  read -r expected_gb expected_src <<< "$(stage_download_expected "$url" macos "$DEST_ROOT/$version/$filename.partial")"
fi
free_gb="$(disk_free_gb)"
if ! stage_download_headroom_ok "${free_gb:-0}" "$expected_gb" "$MIN_FREE_DISK_GB"; then
  reclaim_superseded_restore_ipsws
  free_gb="$(disk_free_gb)"
fi
if ! stage_download_headroom_ok "${free_gb:-0}" "$expected_gb" "$MIN_FREE_DISK_GB"; then
  # A resumable partial for this exact target means the floor already authorised this
  # download and the bytes on disk are download progress, not slack. Re-applying the floor to
  # a partly-downloaded image would re-wedge the lane in the same shape the reclaim just
  # cleared, because the partial itself consumes the headroom the floor demands. Scoped to
  # the exact host filename, so a partial for any other build still faces the floor.
  if [ -f "$DEST_ROOT/$version/$filename.partial" ]; then
    log "RESUME: free ${free_gb}GB below disk floor ${MIN_FREE_DISK_GB}GB but ${filename}.partial is in flight; resuming"
  else
    log "DEFER: free ${free_gb}GB - expected ${expected_gb}GB (+${expected_gb}GB extraction scratch) below disk floor ${MIN_FREE_DISK_GB}GB before staging ${filename} (need $(stage_download_required_gb "$expected_gb" "$MIN_FREE_DISK_GB")GB). size=${expected_src}."
    date +%s > "$DEFER_MARK" 2>/dev/null || true
    exit 0
  fi
fi

out="$DEST_ROOT/$version"
mkdir -p "$out"
log "DOWNLOAD: ${version} (${build}) restore IPSW <- ${url}"

# Download the exact resolved CDN URL. The previous downloader computed $url and then
# discarded it, querying the ipsw.me version API instead -- that API returns 404 for every
# seed build, so no beta host build could ever stage (26A5388g, 26A5416b, 26A5421a).
if curl -fL --retry 5 --retry-delay 15 --retry-connrefused -C - -o "$out/$filename.partial" "$url" >> "$LOG" 2>&1; then
  if [ -n "$sha256" ]; then
    actual="$(shasum -a 256 "$out/$filename.partial" | awk '{print $1}')"
    if [ "$actual" != "$sha256" ]; then
      log "ERROR: sha256 mismatch for ${filename} (want ${sha256} got ${actual}); discarding partial"
      rm -f "$out/$filename.partial"
      exit 1
    fi
    log "OK: sha256 verified for ${filename}"
  fi
  if ! mv "$out/$filename.partial" "$out/$filename"; then
    log "ERROR: download of ${filename} finished but $out/$filename.partial vanished before promotion; not staged"
    exit 1
  fi
  log "DONE: staged exact host restore IPSW at $out/$filename"
  exit 0
fi

log "ERROR: restore IPSW download failed for ${version} (${build}); see $LOG"
exit 1
