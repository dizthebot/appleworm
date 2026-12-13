#!/bin/bash
# variant-refresh.sh — guarded out-of-cycle dyld diff refresh for macOS, iOS, and iPadOS.
# Uses data/intel/<platform>_variant_targets.json to cover the latest five versions as
# adjacent N-1 -> N pairs. Downloads are handled separately by scripts/variant-stage.sh;
# this script only extracts/diffs staged inputs.

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
. "$ROOT/scripts/dyld-cache-lib.sh"
. "$ROOT/scripts/mlx-pause-lock-lib.sh"
MEM="$ROOT/bin/appleworm-mem"
LOCKDIR="$ROOT/work/variant-refresh.lock"
MLX_STOPPED_FOR_REFRESH=0
MLX_PAUSED_FOR_REFRESH=0
MLX_PAUSEF="${APPLEWORM_MLX_PAUSE_FILE:-$ROOT/data/APPLEWORM_MLX_PAUSED}"
MLX_PAUSE_LOCKF="${APPLEWORM_MLX_PAUSE_LOCK_FILE:-${MLX_PAUSEF}.lock}"
MLX_PAUSE_MARKER=""
TARGET_LINES_FILE=""

release_variant_refresh_mlx_pause() {
  if [ "$MLX_PAUSED_FOR_REFRESH" = "1" ] && [ -f "$MLX_PAUSEF" ]; then
    current_marker="$(cat "$MLX_PAUSEF" 2>/dev/null || true)"
    [ "$current_marker" = "$MLX_PAUSE_MARKER" ] && rm -f "$MLX_PAUSEF"
  fi
  MLX_PAUSED_FOR_REFRESH=0
}

# Platform selection: macos | ios | ipados
PLATFORM="macos"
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
    *) shift ;;
  esac
done

configure_platform() {
  case "$PLATFORM" in
    macos)
      TARGETS="$ROOT/data/intel/macos_variant_targets.json"
      WORKDIR="${APPLEWORM_DIFF_WORKDIR:-$ROOT/work/variant-diff}"
      MIN_FREE_DISK_GB="${APPLEWORM_VARIANT_MIN_FREE_DISK_GB:-50}"
      MIN_FREE_RAM_GB="${APPLEWORM_VARIANT_MIN_FREE_RAM_GB:-14}"
      MAX_RSS_GB="${APPLEWORM_VARIANT_MAX_RSS_GB:-28}"
      HOST_CACHE="/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
      IPSW_ROOTS=("$HOME/ipsw-macos")
      ;;
    ios)
      TARGETS="$ROOT/data/intel/ios_variant_targets.json"
      WORKDIR="${APPLEWORM_IOS_DIFF_WORKDIR:-$ROOT/work/variant-diff-ios}"
      MIN_FREE_DISK_GB="${APPLEWORM_IOS_VARIANT_MIN_FREE_DISK_GB:-50}"
      MIN_FREE_RAM_GB="${APPLEWORM_IOS_VARIANT_MIN_FREE_RAM_GB:-14}"
      MAX_RSS_GB="${APPLEWORM_IOS_VARIANT_MAX_RSS_GB:-28}"
      HOST_CACHE=""
      IPSW_ROOTS=("$HOME/ipsw-ios")
      ;;
    ipados)
      TARGETS="$ROOT/data/intel/ipados_variant_targets.json"
      WORKDIR="${APPLEWORM_IPADOS_DIFF_WORKDIR:-$ROOT/work/variant-diff-ipados}"
      MIN_FREE_DISK_GB="${APPLEWORM_IPADOS_VARIANT_MIN_FREE_DISK_GB:-50}"
      MIN_FREE_RAM_GB="${APPLEWORM_IPADOS_VARIANT_MIN_FREE_RAM_GB:-14}"
      MAX_RSS_GB="${APPLEWORM_IPADOS_VARIANT_MAX_RSS_GB:-28}"
      HOST_CACHE=""
      IPSW_ROOTS=("$HOME/ipsw-ipados")
      ;;
    *)
      echo "ERROR: unknown platform '$PLATFORM'; expected macos|ios|ipados" >&2
      exit 2
      ;;
  esac
}
configure_platform

# Modern macOS restore images contain multiple SystemOS DMGs; ipsw extract --files
# and --dyld require --device to select the DMG matching this host. The device id
# is the model identifier (e.g. Mac14,5) that ipsw prints in its multi-DMG error.
HOST_DEVICE=""
if [ "$PLATFORM" = "macos" ]; then
  HOST_DEVICE="$(sysctl -n hw.model 2>/dev/null || true)"
fi

MIN_FREE_RAM_GB="${APPLEWORM_VARIANT_MIN_FREE_RAM_GB:-10}"
RAM_WAIT_SECS="${APPLEWORM_VARIANT_RAM_WAIT_SECS:-2400}"
DIFF_TIMEOUT="${APPLEWORM_VARIANT_DIFF_TIMEOUT:-15m}"
# Bound the whole appleworm-mem diff child; -auto-deadline is per diff internals.
# Default to 1.5h (5400s) so the wrapper kills diff processes that ignore their
# internal context deadline. Long-running but legitimate auto-deadline diffs can
# raise APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS; the diff's internal deadline
# and watchdog remain the real cap, while this wrapper only catches true hangs.
DIFF_OUTER_DEADLINE_SECONDS="${APPLEWORM_VARIANT_DIFF_OUTER_DEADLINE_SECONDS:-5400}"
DIFF_IDLE_SECONDS="${APPLEWORM_VARIANT_DIFF_IDLE_SECONDS:-600}"
MATERIALIZE_BEFORE_DIFF="${APPLEWORM_VARIANT_MATERIALIZE_BEFORE_DIFF:-1}"
MATERIALIZE_TIMEOUT="${APPLEWORM_VARIANT_MATERIALIZE_TIMEOUT:-$DIFF_TIMEOUT}"
MATERIALIZE_DEADLINE="${APPLEWORM_VARIANT_MATERIALIZE_DEADLINE:-45m}"
TARGET_LIMIT="${APPLEWORM_VARIANT_TARGET_LIMIT:-5}"
NO_PROGRESS_BACKOFF_THRESHOLD="${APPLEWORM_VARIANT_DIFF_NO_PROGRESS_BACKOFF_THRESHOLD:-2}"
NO_PROGRESS_BACKOFF_SECONDS="${APPLEWORM_VARIANT_DIFF_NO_PROGRESS_BACKOFF_SECONDS:-21600}"
BACKOFF_DIR="$ROOT/work/variant-refresh-backoff"
VARIANT_EXTRACT_MIN_FREE_GB="${APPLEWORM_VARIANT_EXTRACT_MIN_FREE_GB:-5}"
case "$VARIANT_EXTRACT_MIN_FREE_GB" in
  ''|*[!0-9]*) VARIANT_EXTRACT_MIN_FREE_GB=5 ;;
esac
VARIANT_EXTRACT_IPSW_OVERHEAD_GB="${APPLEWORM_VARIANT_EXTRACT_IPSW_OVERHEAD_GB:-32}"
case "$VARIANT_EXTRACT_IPSW_OVERHEAD_GB" in
  ''|*[!0-9]*) VARIANT_EXTRACT_IPSW_OVERHEAD_GB=32 ;;
esac
PRESSURE_PRUNE_PLATFORMS="macos,ios,ipados"

free_disk_gb() { df -g /System/Volumes/Data | tail -1 | awk '{print $4}'; }

ceil_file_gb() {
  local file="$1"
  local bytes
  bytes="$(stat -c %s "$file" 2>/dev/null || stat -f %z "$file" 2>/dev/null || echo 0)"
  case "$bytes" in
    ''|*[!0-9]*) bytes=0 ;;
  esac
  echo $(( (bytes + 1073741824 - 1) / 1073741824 ))
}

extract_required_free_gb() {
  local file="${1:-}"
  local floor="$VARIANT_EXTRACT_MIN_FREE_GB"
  if [ -n "$file" ] && [ -f "$file" ]; then
    local file_gb required
    file_gb="$(ceil_file_gb "$file")"
    required=$((file_gb + VARIANT_EXTRACT_IPSW_OVERHEAD_GB))
    [ "$required" -gt "$floor" ] && floor="$required"
  fi
  echo "$floor"
}

pressure_prune_extract_floor_once() {
  local floor_gb="$1"
  local phase="$2"
  local label="$3"
  local build="$4"
  local free_before
  free_before="$(free_disk_gb)"
  [ "${free_before:-0}" -lt "$floor_gb" ] || return 0
  if [ ! -f "$ROOT/scripts/variant-cache-maintenance.py" ]; then
    log "WARN: variant-cache-maintenance.py missing; cannot pressure-prune before ${phase} ${label} ${build}."
    return 0
  fi
  log "RECLAIM: ${phase} ${label} ${build} free ${free_before}GB below extract floor ${floor_gb}GB; pressure-pruning reconstructable variant caches/raw IPSWs across ${PRESSURE_PRUNE_PLATFORMS}."
  if python3 "$ROOT/scripts/variant-cache-maintenance.py" --pressure-prune-gb "$floor_gb" --platforms "$PRESSURE_PRUNE_PLATFORMS" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
    local free_after
    free_after="$(free_disk_gb)"
    log "RECLAIM: ${phase} pressure-prune free ${free_before}GB -> ${free_after:-0}GB (extract floor ${floor_gb}GB)."
  else
    local rc=$?
    log "WARN: pressure-prune before ${phase} ${label} ${build} failed rc=$rc; continuing extract-floor check."
  fi
}

extract_disk_floor_ok() {
  local phase="$1" label="$2" build="$3" free_gb="$4" extract_file="${5:-}"
  local required_free_gb
  required_free_gb="$(extract_required_free_gb "$extract_file")"
  if [ "${free_gb:-0}" -lt "$required_free_gb" ]; then
    log "${phase}_DEFER: $label $build free ${free_gb}GB below extract temp floor ${required_free_gb}GB (min=${VARIANT_EXTRACT_MIN_FREE_GB}GB overhead=${VARIANT_EXTRACT_IPSW_OVERHEAD_GB}GB)"
    return 1
  fi
  if [ "${free_gb:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
    log "${phase}_ADMIT: $label $build free ${free_gb}GB below disk floor ${MIN_FREE_DISK_GB}GB; extracting existing IPSW to unlock raw-IPSW retention"
  fi
  return 0
}

# Component binaries that are NOT in the dyld_shared_cache but are high-churn
# variant-diff targets. This intentionally stages bounded executable roots, not
# whole framework trees: service daemons/tools, XPC helper executables, component
# executables, and /usr/local/bin package tools such as Apple container.
# The diff engine falls back to a standalone Mach-O at
# <build>__MacOS/components/<image path> and also compares staged paths to emit
# new_surface_binary leads when a binary appears only in the newer build.
#
# DERIVATION RULE (do not hand-add per-component paths): entries must be CARRIER
# SHAPES, not component names. A component-name allowlist made every advisory
# component whose carrier is a non-cached Mach-O structurally undiffable until a
# human added its exact path -- 22 unfixed overseer source requests, oldest 32d
# (Siri/assistantd, BackgroundAssets, ATS/fontd, Shortcuts, Spotlight). The
# bundle-executable shapes below cover that whole class for non-app carriers:
# .appex, plug-in/QuickLook/Spotlight bundle executables, framework
# Support/Helpers tools, and /usr/bin carriers. App main executables are
# extracted only when typed CVE demand names their bundle or when the bounded
# seed list below names them.
# Each shape ends in [^/]+ so only the executable leaf is staged, never the
# bundle's resource payload. If a new lead needs a component that still is not
# staged, add the missing SHAPE and a case to scripts/test-variant-component-pattern.sh.
COMPONENT_EXTRACT_PATTERN='^(/System/Library/Components/.*\.component/Contents/MacOS/[^/]+|/System/Library/Printers/.*/Contents/MacOS/[^/]+|/System/Library/(FileSystems|Filesystems)/.*\.fs/Contents/(MacOS|bin)/[^/]+|/System/Library/Sandbox/Profiles/.*|/usr/share/sandbox/.*|/System/Library/(PrivateFrameworks|Frameworks)/.*/XPCServices/.*\.xpc/Contents/MacOS/[^/]+|/usr/libexec/[^/]+|/usr/sbin/[^/]+|/usr/local/bin/[^/]+|/System/Library/.*\.(bundle|qlgenerator|mdimporter|saver|plugin|prefPane|component|appex)/Contents/MacOS/[^/]+|/System/Library/(PrivateFrameworks|Frameworks)/[^/]+\.framework/(Versions/[^/]+/)?(Support|Helpers)/[^/]+|/System/Library/(PrivateFrameworks|Frameworks)/[^/]+\.framework/Versions/[^/]+/[^/]+|/System/Library/(PrivateFrameworks|Frameworks)/[^/]+\.framework/(Versions/[^/]+/)?Resources/[^/]+\.app/Contents/MacOS/[^/]+|/usr/bin/[^/]+|/System/Library/(PrivateFrameworks|Frameworks)/[^/]+\.framework/[^/]+)$'
COMPONENT_EXTRACT_PATTERN_ID="$(printf '%s' "$COMPONENT_EXTRACT_PATTERN" | shasum -a 256 | awk '{print substr($1,1,12)}')"

# Bounded .app bundle targets whose main executables are explicit diff-images
# carriers but may live on a separate volume from the executables covered by
# COMPONENT_EXTRACT_PATTERN. Each entry is the absolute bundle path as it appears
# at runtime; the extraction pattern asks for Contents/MacOS/<exec>. Add new
# 149035 diff-images carriers here; do NOT widen this into a blanket
# /System/Applications/* pull (disk-discipline rule).
#
# Runtime verification (after staging 25G76 and 26A434 IPSWs):
#   ./bin/appleworm-mem diff -old 26.6.1 -new 27.0.1 -old-build 25G76 -new-build 26A434 \
#     -images "/System/Applications/System Settings.app/Contents/MacOS/System Settings" -top 20
# should resolve both sides and must not return PARTIAL_IMAGE_ADMISSION=1.
APP_BUNDLE_EXTRACT_TARGETS=(
  # Identified from open 149035 diff-images rows (2026-10-06). Add new carriers
  # here; do not widen to a blanket /System/Applications/* pull.
  "/System/Applications/App Store.app"
  "/System/Applications/Automator.app"
  "/System/Applications/Image Capture.app"
  "/System/Applications/Mail.app"
  "/System/Applications/Photos.app"
  "/System/Applications/Reminders.app"
  "/System/Applications/Shortcuts.app"
  "/System/Applications/System Settings.app"
  "/System/Applications/Utilities/Directory Utility.app"
  "/System/Applications/Utilities/Keychain Access.app"
  "/System/Applications/Utilities/Terminal.app"
)

if [ "$PLATFORM" = "macos" ] && [ -x "$MEM" ]; then
  while IFS= read -r app_bundle_target; do
    [ -n "$app_bundle_target" ] || continue
    APP_BUNDLE_EXTRACT_TARGETS+=("$app_bundle_target")
  done < <("$MEM" variant-demand-app-bundles --platform "$PLATFORM" 2>> "$ROOT/logs/variant-refresh.log" || true)
fi

app_bundle_extract_regex() {
  local pattern="" target escaped_target part
  for target in "${APP_BUNDLE_EXTRACT_TARGETS[@]}"; do
    escaped_target="$(printf '%s' "$target" | sed 's/[.^$*+?(){}|[\\]/\\&/g')"
    part="${escaped_target}/Contents/MacOS/[^/]+"
    if [ -z "$pattern" ]; then
      pattern="$part"
    else
      pattern="${pattern}|${part}"
    fi
  done
  printf '^(%s)$' "$pattern"
}

APP_BUNDLE_EXTRACT_PATTERN="$(app_bundle_extract_regex)"
APP_BUNDLE_EXTRACT_MARKER_ID="$(printf '%s\n' "$APP_BUNDLE_EXTRACT_PATTERN" | shasum -a 256 | awk '{print substr($1,1,12)}')"

component_inputs_current() {
  local side_dir="$1" required_kind="$2"
  local out_dir="$side_dir/components"
  [ -f "$out_dir/.components_extracted.$COMPONENT_EXTRACT_PATTERN_ID" ] || return 1
  appleworm_component_tree_looks_staged "$out_dir" "$required_kind" || return 1
  if [ "$PLATFORM" = "macos" ]; then
    [ -f "$out_dir/.app_bundles_extracted.$APP_BUNDLE_EXTRACT_MARKER_ID" ] || return 1
  fi
  return 0
}

reset_stale_component_tree() {
  local out_dir="$1" marker="$2" label="$3" build="$4"
  [ -d "$out_dir" ] || return 0
  [ ! -f "$marker" ] || return 0
  case "$out_dir" in
    "$WORKDIR"/*/components) ;;
    *)
      log "WARN: refusing stale component reset outside variant workdir: $out_dir"
      return 1
      ;;
  esac
  local tombstone="${out_dir}.stale-${COMPONENT_EXTRACT_PATTERN_ID}.$$"
  rm -rf "$tombstone"
  log "COMPONENT_EXTRACT_RESET: $label $build replacing stale component tree $out_dir (marker .components_extracted.$COMPONENT_EXTRACT_PATTERN_ID absent)"
  if mv "$out_dir" "$tombstone" 2>/dev/null; then
    rm -rf "$tombstone"
  fi
  mkdir -p "$out_dir"
}

find_staged_ipsw_by_build() {
  local build="$1"
  local root candidate
  [ -n "$build" ] || return 1
  for root in "${IPSW_ROOTS[@]}"; do
    [ -e "$root" ] || continue
    for candidate in "$root"/*/*_"${build}"_Restore.ipsw "$root"/*_"${build}"_Restore.ipsw "$root"/"${build}"/*_"${build}"_Restore.ipsw; do
      [ -f "$candidate" ] || continue
      printf '%s\n' "$candidate"
      return 0
    done
  done
  return 1
}

# repair_components_from_installer stages a cache-backed macOS build's standalone binaries from the build's OWN full
# installer (an installer app/root, or the InstallAssistant.pkg the full-installer stager cached) when no raw IPSW
# for it exists. The Go stager owns source discovery, OTA extraction and the absolute->OTA pattern derivation; this
# script only supplies its selector (the carrier shapes defined above) and destination, and still verifies the tree
# and writes its own markers afterwards. It never fetches.
repair_components_from_installer() {
  local build="$1" out_dir="$2" pattern="$3" what="$4"
  [ "$PLATFORM" = "macos" ] || return 1
  [ -x "$MEM" ] || return 1
  mkdir -p "$out_dir"
  log "${what}_INSTALLER_REPAIR: $build staging from the build's own full installer (no raw IPSW staged)"
  if "$MEM" variant-full-installer-stage --platform "$PLATFORM" --repair-components "$build" \
      --extract-pattern "$pattern" --components-dir "$out_dir" --min-free-gb "$MIN_FREE_DISK_GB" \
      --timeout-sec "${APPLEWORM_VARIANT_INSTALLER_REPAIR_TIMEOUT_SEC:-3600}" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
    log "${what}_INSTALLER_REPAIR_DONE: $build"
    return 0
  fi
  log "WARN: ${what}_INSTALLER_REPAIR failed for $build; see logs/variant-refresh.log (BLOCKED_COMPONENT_REPAIR names the missing installer source)."
  return 1
}

# extract_component_trees ensures standalone component Mach-Os are staged beside
# the dyld cache for a given side. For IPSW inputs this runs ipsw extract --files.
# For the LIVE HOST cache input the diff engine's live-filesystem fallback is the
# correct same-build source, so no copy is performed. For any other cache input,
# repair stale/missing component trees from the matching raw IPSW when it is still
# staged; if the raw IPSW was already reclaimed, the side must NOT be marked
# complete or standalone-component diffs stay silently empty.
extract_component_trees() {
  local kind="$1" file="$2" build="$3" label="$4"
  local host_build=""
  local required_kind="any"
  local extract_kind="$kind" extract_file="$file"
  [ "$PLATFORM" = "macos" ] && required_kind="policy"
  if [ "$PLATFORM" = "macos" ]; then
    host_build="$(sw_vers -buildVersion 2>/dev/null || true)"
  fi
  # Live host cache uses the live filesystem fallback; just mark the placeholder.
  if [ "$kind" != "ipsw" ] && [ -n "$host_build" ] && [ "$build" = "$host_build" ]; then
    local placeholder_dir="$WORKDIR/$label/${build}__MacOS/components"
    mkdir -p "$placeholder_dir"
    touch "$placeholder_dir/.components_extracted.$COMPONENT_EXTRACT_PATTERN_ID" "$placeholder_dir/.components_extracted"
    return 0
  fi
  local side_dir=""
  if [ "$kind" = "cache" ]; then
    # The cache already lives in its build-scoped root (e.g. <build>__MacOS or
    # <build>__Mac14,5). Components must be beside it under that same root.
    side_dir="$(dirname "$file")"
  else
    # For IPSW extraction, create a device-specific root so the diff engine's
    # component lookup matches the cache root ipsw will emit.
    if [ "$PLATFORM" = "macos" ] && [ -n "$HOST_DEVICE" ]; then
      side_dir="$WORKDIR/$label/${build}__${HOST_DEVICE}"
    else
      side_dir="$WORKDIR/$label/${build}__MacOS"
    fi
  fi
  local out_dir="$side_dir/components"
  local marker="$out_dir/.components_extracted.$COMPONENT_EXTRACT_PATTERN_ID"
  local legacy_marker="$out_dir/.components_extracted"
  # A marker is only trusted when the tree it claims to describe is non-empty.
  if [ -f "$marker" ] && appleworm_component_tree_looks_staged "$out_dir" "$required_kind"; then
    return 0
  fi
  if [ "$kind" = "cache" ]; then
    extract_file="$(find_staged_ipsw_by_build "$build" || true)"
    if [ -n "$extract_file" ]; then
      extract_kind="ipsw"
      log "COMPONENT_EXTRACT_REPAIR: $label $build using staged IPSW $extract_file beside cache $file"
    else
      repair_components_from_installer "$build" "$out_dir" "$COMPONENT_EXTRACT_PATTERN" "COMPONENT" || true
    fi
  fi
  if [ "$extract_kind" = "ipsw" ]; then
    reset_stale_component_tree "$out_dir" "$marker" "$label" "$build" || return 1
  fi
  mkdir -p "$out_dir"
  if [ "$extract_kind" = "ipsw" ]; then
    # Re-evaluate the same disk floor per side, not once per pass. Component
    # staging is ~3.6 GB per side since the carrier-shape pattern replaced the
    # component-name allowlist, so a pass that started above the floor can still
    # exhaust the volume midway through the last-five sides. Defer instead.
    local free_gb
    pressure_prune_extract_floor_once "$(extract_required_free_gb "$extract_file")" "COMPONENT_EXTRACT" "$label" "$build"
    free_gb="$(free_disk_gb)"
    # Keep MIN_FREE_DISK_GB enforced per side through the shared soft/hard floor gate.
    if ! extract_disk_floor_ok "COMPONENT_EXTRACT" "$label" "$build" "$free_gb" "$extract_file"; then
      return 1
    fi
    log "COMPONENT_EXTRACT: $label $build -> $out_dir"
    extract_args=(extract --files --pattern "$COMPONENT_EXTRACT_PATTERN" --output "$out_dir")
    if [ "$PLATFORM" = "macos" ] && [ -n "$HOST_DEVICE" ]; then
      extract_args+=(--device "$HOST_DEVICE")
    fi
    extract_args+=("$extract_file")
    if ipsw "${extract_args[@]}" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
      # ipsw --files preserves the full DMG path under an extra <build>__<device>/
      # directory, so flatten it back to out_dir/ so the diff engine finds
      # components/<image-path> directly.
      for nested in "$out_dir"/"${build}"__*/; do
        [ -d "$nested" ] || continue
        (cd "$nested" && tar -cf - .) | (cd "$out_dir" && tar -xf -)
        rm -rf "$nested"
      done
      log "COMPONENT_EXTRACT: $label $build done"
    else
      log "WARN: component extraction failed for $label $build (rc=$?)"
      return 1
    fi
  fi
  if ! appleworm_component_tree_looks_staged "$out_dir" "$required_kind"; then
    rm -f "$marker" "$legacy_marker"
    log "COMPONENT_STAGE_BLOCKED: $label $build kind=$kind staged 0 standalone component binaries under $out_dir; standalone-component variant diffs (/usr/sbin/*, /usr/libexec/*, .xpc helper executables) return an empty artifact for this side until the exact IPSW for $build is staged (scripts/variant-stage.sh --platform $PLATFORM)"
    return 1
  fi
  touch "$marker" "$legacy_marker"
}

# extract_app_bundle_binaries pulls the main executables of a bounded set of .app
# bundles into the same components/ tree. These carriers are named explicitly in
# diff-images rows (e.g. System Settings) and may live on a volume that the broad
# COMPONENT_EXTRACT_PATTERN does not reliably cover for every build. The pull is
# per-bundle and regex-bounded, not a full root-fs extraction.
extract_app_bundle_binaries() {
  local kind="$1" file="$2" build="$3" label="$4"
  local host_build=""
  local extract_kind="$kind" extract_file="$file"
  if [ "$PLATFORM" = "macos" ]; then
    host_build="$(sw_vers -buildVersion 2>/dev/null || true)"
  fi
  if [ "$PLATFORM" != "macos" ]; then
    return 0
  fi
  # Live host cache uses the live filesystem fallback; just mark the placeholder.
  if [ "$kind" != "ipsw" ] && [ -n "$host_build" ] && [ "$build" = "$host_build" ]; then
    local placeholder_dir="$WORKDIR/$label/${build}__MacOS/components"
    mkdir -p "$placeholder_dir"
    touch "$placeholder_dir/.app_bundles_extracted.$APP_BUNDLE_EXTRACT_MARKER_ID" "$placeholder_dir/.app_bundles_extracted"
    return 0
  fi
  local side_dir=""
  if [ "$kind" = "cache" ]; then
    side_dir="$(dirname "$file")"
  else
    if [ -n "$HOST_DEVICE" ]; then
      side_dir="$WORKDIR/$label/${build}__${HOST_DEVICE}"
    else
      side_dir="$WORKDIR/$label/${build}__MacOS"
    fi
  fi
  local out_dir="$side_dir/components"
  local marker="$out_dir/.app_bundles_extracted.$APP_BUNDLE_EXTRACT_MARKER_ID"
  local legacy_marker="$out_dir/.app_bundles_extracted"
  local installer_repaired=0
  if [ -f "$marker" ]; then
    return 0
  fi
  if [ "$kind" != "ipsw" ]; then
    extract_file="$(find_staged_ipsw_by_build "$build" || true)"
    if [ -z "$extract_file" ]; then
      # No IPSW: stage the bundle executables from the build's own full installer. If that source is also
      # absent, leave the marker absent so a later pass with the IPSW or installer will retry.
      repair_components_from_installer "$build" "$out_dir" "$APP_BUNDLE_EXTRACT_PATTERN" "APP_BUNDLE" || return 1
      installer_repaired=1
    else
      extract_kind="ipsw"
      log "APP_BUNDLE_EXTRACT_REPAIR: $label $build using staged IPSW $extract_file beside cache $file"
    fi
  fi
  if [ "$installer_repaired" != "1" ]; then
  mkdir -p "$out_dir"
  local free_gb
  pressure_prune_extract_floor_once "$(extract_required_free_gb "$extract_file")" "APP_BUNDLE_EXTRACT" "$label" "$build"
  free_gb="$(free_disk_gb)"
  if ! extract_disk_floor_ok "APP_BUNDLE_EXTRACT" "$label" "$build" "$free_gb" "$extract_file"; then
    return 1
  fi
  log "APP_BUNDLE_EXTRACT: $label $build -> $out_dir"
  local extract_args=(extract --files --pattern "$APP_BUNDLE_EXTRACT_PATTERN" --output "$out_dir")
  if [ -n "$HOST_DEVICE" ]; then
    extract_args+=(--device "$HOST_DEVICE")
  fi
  extract_args+=("$extract_file")
  if ! ipsw "${extract_args[@]}" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
    log "WARN: app bundle batch extraction failed for $label $build (rc=$?)"
    return 1
  fi
  # ipsw --files preserves the full DMG path under an extra <build>__<device>/
  # directory, so flatten it back to out_dir/.
  for nested in "$out_dir"/"${build}"__*/; do
    [ -d "$nested" ] || continue
    (cd "$nested" && tar -cf - .) | (cd "$out_dir" && tar -xf -)
    rm -rf "$nested"
  done
  fi
  local extracted=0
  local missing=0
  for target in "${APP_BUNDLE_EXTRACT_TARGETS[@]}"; do
    # Verify the bundle executable exists where the diff engine will look.
    if find "$out_dir$target/Contents/MacOS" -maxdepth 1 -type f 2>/dev/null | grep -q .; then
      extracted=$((extracted + 1))
    else
      missing=$((missing + 1))
      log "WARN: app bundle extraction produced no executable for $target $label $build"
    fi
  done
  if [ "$extracted" = "0" ]; then
    log "WARN: app bundle extraction produced zero executables for $label $build (missing=$missing)"
    return 1
  fi
  if [ "$missing" != "0" ]; then
    log "APP_BUNDLE_EXTRACT_PARTIAL: $label $build extracted=$extracted missing=$missing"
  fi
  touch "$marker" "$legacy_marker"
}

trap 'rc=$?; [ -n "$TARGET_LINES_FILE" ] && rm -f "$TARGET_LINES_FILE"; release_variant_refresh_mlx_pause; appleworm_mlx_pause_lock_release "$MLX_PAUSE_LOCKF"; [ "$MLX_STOPPED_FOR_REFRESH" = "1" ] && restart_mlx_after_refresh || true; rmdir "$LOCKDIR" 2>/dev/null; exit "$rc"' EXIT

log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*"; }

free_ram_gb() {
  vm_stat | awk '
    /page size of/ { for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+$/) ps=$i }
    /Pages free/ { f=$3 }
    /Pages inactive/ { ia=$3 }
    /Pages speculative/ { sp=$3 }
    END { gsub(/\./,"",f); gsub(/\./,"",ia); gsub(/\./,"",sp); printf "%d", (f+ia+sp)*ps/1073741824 }'
}

resolve_input() {
  version="$1"
  build="$2"
  local glob=""
  local required_kind="any"
  [ "$PLATFORM" = "macos" ] && required_kind="policy"
  if [ "$PLATFORM" = "macos" ]; then
    glob="UniversalMac_${version}_${build}_Restore.ipsw"
  else
    glob="*_${version}_${build}_Restore.ipsw"
  fi
  if [ "$PLATFORM" = "macos" ]; then
    host_build="$(sw_vers -buildVersion 2>/dev/null || true)"
    if [ "$build" = "$host_build" ] && appleworm_dyld_cache_looks_complete "$HOST_CACHE"; then
      printf 'cache\t%s\n' "$HOST_CACHE"
      return 0
    fi
  fi
  # Prefer an already-extracted dyld cache in the work dir only when its
  # standalone component tree is staged too. App/tool CVE carriers are often
  # outside the dyld cache; a cache-only side makes those scoped diffs resolve no
  # bytes and emit an empty artifact. If the cache exists but components are
  # empty, fall through to an exact IPSW if present, otherwise report missing
  # input so variant-stage downloads the build for component extraction.
  cache_file="$(appleworm_find_complete_extracted_dyld_cache "$WORKDIR" "$build" || true)"
  if [ -n "$cache_file" ]; then
    cache_dir="$(dirname "$cache_file")"
    if component_inputs_current "$cache_dir" "$required_kind"; then
      printf 'cache\t%s\n' "$cache_file"
      return 0
    fi
    log "STALE_COMPONENT_INPUT: ${version}(${build}) dyld cache exists at ${cache_file} but component/app markers are stale or missing; keeping dyld cache-backed and repairing components from staged IPSW if available" >&2
    printf 'cache\t%s\n' "$cache_file"
    return 0
  fi
  for root in "${IPSW_ROOTS[@]}"; do
    for base in "$root" "$root/$version" "$root/$build"; do
      [ -e "$base" ] || continue
      # shellcheck disable=SC2086
      for candidate in "$base"/$glob; do
        [ -f "$candidate" ] || continue
        printf 'ipsw\t%s\n' "$candidate"
        return 0
      done
    done
  done
  if [ -n "${cache_without_components:-}" ]; then
    log "MISSING_COMPONENT_INPUT: ${version}(${build}) dyld cache exists at ${cache_without_components} but component tree is empty; run scripts/variant-stage.sh --platform ${PLATFORM}" >&2
  fi
  return 1
}

append_diff_args() {
  side="$1"
  kind="$2"
  file="$3"
  if [ "$kind" = "cache" ]; then
    DIFF_ARGS+=("-${side}-cache" "$file")
  else
    DIFF_ARGS+=("-${side}-ipsw" "$file")
  fi
}

append_materialize_args() {
  side="$1"
  kind="$2"
  file="$3"
  if [ "$kind" = "cache" ]; then
    MATERIALIZE_ARGS+=("-${side}-cache" "$file")
  else
    MATERIALIZE_ARGS+=("-${side}-ipsw" "$file")
  fi
}

run_diff_with_outer_deadline() {
  local pair_log rc
  pair_log="$(mktemp "${TMPDIR:-/tmp}/appleworm-variant-diff.XXXXXX")"
  case "${DIFF_OUTER_DEADLINE_SECONDS:-}" in
    ''|*[!0-9]*|0)
      "$MEM" "${DIFF_ARGS[@]}" > "$pair_log" 2>&1 || rc=$?
      ;;
    *)
      if [ -x "$ROOT/scripts/bounded-command.sh" ]; then
        "$ROOT/scripts/bounded-command.sh" --deadline "$DIFF_OUTER_DEADLINE_SECONDS" \
          --idle-seconds "$DIFF_IDLE_SECONDS" --progress-file "$pair_log" -- \
          "$MEM" "${DIFF_ARGS[@]}" > "$pair_log" 2>&1 || rc=$?
      else
        "$MEM" "${DIFF_ARGS[@]}" > "$pair_log" 2>&1 || rc=$?
      fi
      ;;
  esac
  cat "$pair_log" >> "$ROOT/logs/variant-refresh.log"
  rm -f "$pair_log"
  return "${rc:-0}"
}

variant_log_bytes() {
  if [ -f "$ROOT/logs/variant-refresh.log" ]; then
    wc -c < "$ROOT/logs/variant-refresh.log" | tr -d ' '
  else
    printf '0\n'
  fi
}

pair_backoff_key() {
  # Key on build identity only: platform + old build + new build. The resolved
  # input kind/path for the same build flips between runs (IPSW -> extracted
  # cache once components are staged, old/<build>__* vs new/<build>__* depending
  # on which side extracted it), and a path-keyed state reset the no-progress
  # count to 1 on every run, so the 6h backoff never engaged and the same
  # timing-out pair burned the full outer deadline every refresh. Args: old_build
  # old_kind old_file new_build new_kind new_file (kind/file kept for callers).
  printf '%s\n' "$PLATFORM|$1|$4" | shasum -a 256 | awk '{print substr($1,1,16)}'
}

pair_backoff_state_path() {
  printf '%s/%s.state\n' "$BACKOFF_DIR" "$1"
}

pair_input_signature() {
  # A failed diff is eligible again only after its producer or either input
  # changes. Paths alone are unstable across retention and cache moves.
  local old_file="$1" new_file="$2" producer
  producer="$(shasum -a 256 "$ROOT/scripts/variant-refresh.sh" "$MEM" 2>/dev/null | shasum -a 256 | awk '{print $1}')"
  printf '%s|%s|%s\n' "$producer" \
    "$(stat -f '%z:%m' "$old_file" 2>/dev/null || true)" \
    "$(stat -f '%z:%m' "$new_file" 2>/dev/null || true)" | shasum -a 256 | awk '{print $1}'
}

pair_backoff_active() {
  local state="$1"
  local old_build="$2"
  local new_build="$3"
  local signature="$4"
  local now until count recorded_signature
  [ -f "$state" ] || return 1
  now="$(date +%s)"
  until="$(awk -F= '$1=="blocked_until"{print $2; exit}' "$state" 2>/dev/null || true)"
  count="$(awk -F= '$1=="count"{print $2; exit}' "$state" 2>/dev/null || true)"
  recorded_signature="$(awk -F= '$1=="input_signature"{print $2; exit}' "$state" 2>/dev/null || true)"
  if [ -n "$recorded_signature" ] && [ "$recorded_signature" = "$signature" ] && [ "${count:-0}" -ge "$NO_PROGRESS_BACKOFF_THRESHOLD" ]; then
    log "VARIANT_DIFF_BACKOFF: ${PLATFORM} pair ${old_build}->${new_build} unchanged input/producer; no-progress count=$count state=$state"
    return 0
  fi
  if [ -n "$recorded_signature" ] && [ "$recorded_signature" != "$signature" ]; then
    return 1
  fi
  case "${until:-0}" in
    ''|*[!0-9]*) until=0 ;;
  esac
  if [ "$until" -gt "$now" ]; then
    log "VARIANT_DIFF_BACKOFF: ${PLATFORM} pair ${old_build}->${new_build} skipped; no-progress count=${count:-unknown} blocked_until=${until} state=$state"
    return 0
  fi
  return 1
}

clear_pair_backoff() {
  local state="$1"
  [ -f "$state" ] && rm -f "$state"
}

record_no_progress_diff_failure() {
  local state="$1"
  local old_build="$2"
  local new_build="$3"
  local signature="$4"
  local count now until tmp
  mkdir -p "$BACKOFF_DIR"
  count="$(awk -F= '$1=="count"{print $2; exit}' "$state" 2>/dev/null || true)"
  case "${count:-0}" in
    ''|*[!0-9]*) count=0 ;;
  esac
  count=$((count + 1))
  now="$(date +%s)"
  until=0
  if [ "$count" -ge "$NO_PROGRESS_BACKOFF_THRESHOLD" ] && [ "$NO_PROGRESS_BACKOFF_SECONDS" -gt 0 ]; then
    until=$((now + NO_PROGRESS_BACKOFF_SECONDS))
  fi
  tmp="$state.$$"
  {
    printf 'count=%s\n' "$count"
    printf 'blocked_until=%s\n' "$until"
    printf 'platform=%s\n' "$PLATFORM"
    printf 'old_build=%s\n' "$old_build"
    printf 'new_build=%s\n' "$new_build"
    printf 'updated_unix=%s\n' "$now"
    printf 'input_signature=%s\n' "$signature"
  } > "$tmp"
  mv -f "$tmp" "$state"
  log "VARIANT_DIFF_NO_PROGRESS: ${PLATFORM} pair ${old_build}->${new_build} count=${count} threshold=${NO_PROGRESS_BACKOFF_THRESHOLD} blocked_until=${until} state=$state"
}

record_pair_coverage() {
  local old_ver="$1"
  local old_build="$2"
  local old_kind="$3"
  local old_file="$4"
  local new_ver="$5"
  local new_build="$6"
  local new_kind="$7"
  local new_file="$8"
  local marker_dir marker tmp legacy_marker_dir legacy_marker
  marker_dir="$ROOT/data/learning/variant-pair-coverage/$PLATFORM"
  marker="$marker_dir/${old_build}__${new_build}.json"
  tmp="$marker.tmp.$$"
  legacy_marker_dir="$WORKDIR/coverage"
  legacy_marker="$legacy_marker_dir/${old_build}__${new_build}.json"
  mkdir -p "$marker_dir"
  if python3 - "$tmp" "$PLATFORM" "$old_ver" "$old_build" "$old_kind" "$old_file" "$new_ver" "$new_build" "$new_kind" "$new_file" <<'PY'
import json
import sys
from datetime import datetime, timezone

out, platform, old_ver, old_build, old_kind, old_file, new_ver, new_build, new_kind, new_file = sys.argv[1:]
with open(out, "w") as f:
    json.dump({
        "platform": platform,
        "old_version": old_ver,
        "old_build": old_build,
        "old_input_kind": old_kind,
        "old_input": old_file,
        "new_version": new_ver,
        "new_build": new_build,
        "new_input_kind": new_kind,
        "new_input": new_file,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }, f, indent=2)
    f.write("\n")
PY
  then
    mv -f "$tmp" "$marker"
    mkdir -p "$legacy_marker_dir"
    cp -f "$marker" "$legacy_marker"
  else
    rm -f "$tmp"
    log "WARN: failed to write ${PLATFORM} pair coverage marker ${old_build}->${new_build}."
    return 1
  fi
}

materialize_pair_inputs() {
  local old_ver="$1"
  local old_build="$2"
  local old_kind="$3"
  local old_file="$4"
  local new_ver="$5"
  local new_build="$6"
  local new_kind="$7"
  local new_file="$8"
  local rc=0

  if [ "$old_kind" = "ipsw" ] || [ "$new_kind" = "ipsw" ]; then
    MATERIALIZE_ARGS=(variant-materialize -old "$old_ver" -old-build "$old_build" -new "$new_ver" -new-build "$new_build" -platform "$PLATFORM")
    append_materialize_args old "$old_kind" "$old_file"
    append_materialize_args new "$new_kind" "$new_file"
    MATERIALIZE_ARGS+=(-work-dir "$WORKDIR" -min-free-gb "$MIN_FREE_RAM_GB" -max-rss-gb "$MAX_RSS_GB" -timeout "$MATERIALIZE_TIMEOUT" -deadline "$MATERIALIZE_DEADLINE")
    log "MATERIALIZE_PAIR: ${old_ver}(${old_build})[$old_kind] -> ${new_ver}(${new_build})[$new_kind]"
    if "$MEM" "${MATERIALIZE_ARGS[@]}" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
      log "MATERIALIZE_PAIR_DONE: ${PLATFORM} ${old_build}->${new_build}"
    else
      rc=$?
      log "WARN: ${PLATFORM} variant-materialize exited rc=${rc} for pair ${old_build}->${new_build}; diff loop will retry the exact pair."
      return 1
    fi
  else
    log "MATERIALIZE_PAIR_SKIP: ${old_build}->${new_build} already cache-backed"
  fi

  extract_component_trees "$old_kind" "$old_file" "$old_build" "old" || rc=1
  extract_component_trees "$new_kind" "$new_file" "$new_build" "new" || rc=1
  extract_app_bundle_binaries "$old_kind" "$old_file" "$old_build" "old" || rc=1
  extract_app_bundle_binaries "$new_kind" "$new_file" "$new_build" "new" || rc=1
  return "$rc"
}

run_materialization_sweep() {
  [ "$MATERIALIZE_BEFORE_DIFF" = "1" ] || return 0
  local materialized=0
  local materialize_missing=0
  local materialize_failed=0
  local i new_ver new_build new_title new_device old_ver old_build old_title old_device
  local old_res new_res old_kind old_file new_kind new_file

  log "MATERIALIZE_START: ${PLATFORM} pre-diff sweep over staged inputs."
  for ((i=0; i<${#TARGET_LINES[@]}-1; i++)); do
    IFS=$'\t' read -r new_ver new_build new_title new_device <<< "${TARGET_LINES[$i]}"
    IFS=$'\t' read -r old_ver old_build old_title old_device <<< "${TARGET_LINES[$((i+1))]}"
    old_res="$(resolve_input "$old_ver" "$old_build" || true)"
    new_res="$(resolve_input "$new_ver" "$new_build" || true)"
    if [ -z "$old_res" ] || [ -z "$new_res" ]; then
      log "MATERIALIZE_MISSING_INPUT: ${old_ver}(${old_build})->${new_ver}(${new_build}) old=${old_res:-missing} new=${new_res:-missing}; run scripts/variant-stage.sh --platform ${PLATFORM}"
      materialize_missing=$((materialize_missing+1))
      continue
    fi
    old_kind="${old_res%%$'\t'*}"; old_file="${old_res#*$'\t'}"
    new_kind="${new_res%%$'\t'*}"; new_file="${new_res#*$'\t'}"
    if materialize_pair_inputs "$old_ver" "$old_build" "$old_kind" "$old_file" "$new_ver" "$new_build" "$new_kind" "$new_file"; then
      materialized=$((materialized+1))
    else
      materialize_failed=$((materialize_failed+1))
    fi
  done
  log "MATERIALIZE_DONE: ${PLATFORM} pre-diff sweep pairs_ok=${materialized} missing_pairs=${materialize_missing} failed_pairs=${materialize_failed}."
  return 0
}

run_variant_retention_after_materialize() {
  [ "$MATERIALIZE_BEFORE_DIFF" = "1" ] || return 0
  if [ ! -f "$ROOT/scripts/variant-cache-maintenance.py" ] || ! command -v python3 >/dev/null 2>&1; then
    log "RETAIN_SKIP: variant-cache-maintenance.py or python3 unavailable after materialization."
    return 0
  fi
  log "RETAIN: ${PLATFORM} pruning redundant staged/raw variant inputs after materialization."
  if python3 "$ROOT/scripts/variant-cache-maintenance.py" --retain --platforms "$PLATFORM" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
    log "RETAIN_DONE: ${PLATFORM} post-materialization retention complete."
  else
    local rc=$?
    log "WARN: ${PLATFORM} post-materialization retention exited rc=${rc}; continuing to diff."
  fi
}

mkdir -p "$WORKDIR" "$ROOT/work" "$ROOT/logs" "$BACKOFF_DIR"

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another variant-refresh holds $LOCKDIR; no-op."
  exit 0
fi

restart_mlx_after_refresh() {
  local attempt=1
  while [ "$attempt" -le 2 ]; do
    if "$ROOT/scripts/mlx-server.sh" ensure >> "$ROOT/logs/variant-refresh.log" 2>&1; then
      return 0
    fi
    log "WARN: MLX restart attempt ${attempt} failed after variant-refresh."
    sleep 5
    attempt=$((attempt + 1))
  done
  log "ERROR: MLX restart still failed after variant-refresh; status=$("$ROOT/scripts/mlx-server.sh" status-detail 2>/dev/null || true)."
  return 1
}

if [ ! -s "$TARGETS" ]; then
  log "ABORT: missing $TARGETS"
  exit 1
fi

pressure_prune_extract_floor_once "$VARIANT_EXTRACT_MIN_FREE_GB" "REFRESH_START" "$PLATFORM" "all"
FREE_GB="$(free_disk_gb)"
if [ "${FREE_GB:-0}" -lt "$VARIANT_EXTRACT_MIN_FREE_GB" ]; then
  log "ABORT: free ${FREE_GB}GB below hard extract floor ${VARIANT_EXTRACT_MIN_FREE_GB}GB."
  exit 0
fi
if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
  log "ADMIT: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB; variant-refresh starts no downloads and may extract already-staged IPSWs to unlock raw-IPSW retention."
else
  log "free disk ${FREE_GB}GB OK (floor ${MIN_FREE_DISK_GB}GB)."
fi

mkdir -p "$(dirname "$MLX_PAUSEF")"
MLX_PAUSE_MARKER="variant-refresh $(date -u +%FT%TZ) pid=$$"
if appleworm_mlx_variant_pause_claim "$MLX_PAUSEF" "$MLX_PAUSE_LOCKF" "$MLX_PAUSE_MARKER" 10; then
  MLX_PAUSED_FOR_REFRESH=1
  log "pausing MLX on-demand via $MLX_PAUSEF."
else
  pause_claim_rc=$?
  case "${APPLEWORM_MLX_PAUSE_CLAIM_RESULT:-guard-error}" in
    preserved-foreign)
      log "MLX pause marker already present at $MLX_PAUSEF."
      ;;
    preserved-live-owner|preserved-unknown-owner)
      log "another variant-refresh owns or may own $MLX_PAUSEF (${APPLEWORM_MLX_PAUSE_CLAIM_RESULT}); no-op."
      exit 0
      ;;
    *)
      log "ABORT: could not claim MLX pause marker $MLX_PAUSEF (result=${APPLEWORM_MLX_PAUSE_CLAIM_RESULT:-unknown} rc=$pause_claim_rc)."
      exit 1
      ;;
  esac
fi

MLX_STATUS="$("$ROOT/scripts/mlx-server.sh" status 2>/dev/null || true)"
if [ "$MLX_STATUS" = "up" ]; then
  log "stopping MLX server for variant-refresh RAM headroom."
  if "$ROOT/scripts/mlx-server.sh" stop >> "$ROOT/logs/variant-refresh.log" 2>&1; then
    MLX_STOPPED_FOR_REFRESH=1
  else
    log "WARN: MLX stop failed; continuing guarded RAM wait."
  fi
fi

waited=0
while [ "$(free_ram_gb)" -lt "$MIN_FREE_RAM_GB" ]; do
  if [ "$waited" -ge "$RAM_WAIT_SECS" ]; then
    log "DEFER: only $(free_ram_gb)GB free RAM after ${waited}s (need ${MIN_FREE_RAM_GB}GB)."
    exit 0
  fi
  log "waiting RAM headroom: $(free_ram_gb)GB free, need ${MIN_FREE_RAM_GB}GB (${waited}/${RAM_WAIT_SECS}s)."
  sleep 120
  waited=$((waited+120))
done
log "RAM headroom OK: $(free_ram_gb)GB free."

# Over-cap variant-diff intents: the in-cycle direct-yield wrapper fails fast on
# a typed executor deadline above its cap (multi-tranche umbrella diffs such as
# the 7-image WebKit set) and hands the intent here, deduplicated by shared
# artifact. These are DEMANDED by a live queue lead, so they run FIRST, right
# after RAM headroom and before the materialization sweep and the per-pair loop.
# Running them at the tail starved them: the 4h autostage wrapper
# (APPLEWORM_VARIANT_REFRESH_MAX_SECONDS) killed the refresh mid-pair-loop (exit 124)
# and OVER_CAP_DRAIN never executed, so intents sat undrained for days while the
# hunter re-leased the lead (source request
# 20261017-over-cap-drain-starved-and-relase-spam.md). Each intent is bounded by
# its own drain_deadline_seconds + grace and retired after MAX_ATTEMPTS, so the
# head position cannot wedge the pair sweep. Never aborts the refresh.
OVER_CAP_DRAIN="$ROOT/scripts/variant-over-cap-drain.sh"
if [ -x "$OVER_CAP_DRAIN" ] && [ -s "$WORKDIR/over-cap-intents.jsonl" ]; then
  log "OVER_CAP_DRAIN: ${PLATFORM} draining $WORKDIR/over-cap-intents.jsonl before pair loop."
  "$OVER_CAP_DRAIN" "$WORKDIR" >> "$ROOT/logs/variant-refresh.log" 2>&1 || log "WARN: ${PLATFORM} over-cap drain exited rc=$?; refresh continues."
fi

# Self-heal: the newest and highest-signal adjacency is the live host build paired
# with the build it shipped from (the current security-patch diff). Nothing else
# guarantees the manifest gains the host build on an OS bump -- tart-restore-stage
# only persists it lazily when it stages that exact base, so a host that advanced
# via a registry/base-refresh path (as 26A434 did) leaves the manifest a build
# behind and the freshest patch pair is never diffed. Derive the host build from
# sw_vers (nothing hardcoded) and, if it is absent from the manifest, resolve +
# persist it via the shared AppleDB producer in SORTED order (the only position
# safe for adjacency-pairing consumers; see scripts/apple_build_order.py). This is
# best-effort: a network/AppleDB failure logs and continues, because downloads and
# diffs are already best-effort and must never wedge the refresh pass.
if [ "$PLATFORM" = "macos" ]; then
  HOST_BUILD="$(sw_vers -buildVersion 2>/dev/null || true)"
  HOST_VER="$(sw_vers -productVersion 2>/dev/null || true)"
  if [ -n "$HOST_BUILD" ] && [ -n "$HOST_VER" ]; then
    if python3 - "$TARGETS" "$HOST_BUILD" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
sys.exit(0 if any(r.get("build") == sys.argv[2] for r in rows) else 1)
PY
    then
      :
    else
      log "SELF-HEAL: host build ${HOST_VER} (${HOST_BUILD}) absent from $TARGETS; resolving via AppleDB (sorted)"
      if python3 "$ROOT/scripts/appledb-resolve-ipsw.py" \
          --version "$HOST_VER" --build "$HOST_BUILD" \
          --manifest "$TARGETS" --position sorted --prefer beta >>"${APPLEWORM_VARIANT_REFRESH_LOG:-/dev/stderr}" 2>&1; then
        log "SELF-HEAL: persisted host build ${HOST_VER} (${HOST_BUILD}) into $TARGETS"
      else
        log "SELF-HEAL: AppleDB resolve failed for ${HOST_VER} (${HOST_BUILD}); continuing without it"
      fi
    fi
  fi
fi

TARGET_LINES_FILE="$ROOT/work/variant-target-lines-$$"
if ! python3 - "$TARGETS" "$TARGET_LIMIT" > "$TARGET_LINES_FILE" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
limit = int(sys.argv[2]) if sys.argv[2].lstrip('-').isdigit() else 5
if limit <= 0 or limit > len(rows):
    limit = len(rows)
for row in rows[:limit]:
    print("\t".join([row.get("version", ""), row.get("build", ""), row.get("title", ""), row.get("device", "")]))
PY
then
  log "ERROR: failed to parse $TARGETS"
  exit 1
fi
TARGET_LINES=()
while IFS= read -r line; do
  [ -n "$line" ] && TARGET_LINES+=("$line")
done < "$TARGET_LINES_FILE"

if [ "${#TARGET_LINES[@]}" -lt "$TARGET_LIMIT" ]; then
  log "WARN: ${PLATFORM} variant manifest has only ${#TARGET_LINES[@]} target(s) (limit=$TARGET_LIMIT)."
fi

run_materialization_sweep
run_variant_retention_after_materialize

ran=0
missing=0
failed=0
backoff=0
# Manifest is newest -> oldest; diff every adjacent older -> newer pair.
for ((i=0; i<${#TARGET_LINES[@]}-1; i++)); do
  IFS=$'\t' read -r new_ver new_build new_title new_device <<< "${TARGET_LINES[$i]}"
  IFS=$'\t' read -r old_ver old_build old_title old_device <<< "${TARGET_LINES[$((i+1))]}"
  old_res="$(resolve_input "$old_ver" "$old_build" || true)"
  new_res="$(resolve_input "$new_ver" "$new_build" || true)"
  if [ -z "$old_res" ] || [ -z "$new_res" ]; then
    log "MISSING_INPUT: ${old_ver}(${old_build})->${new_ver}(${new_build}) old=${old_res:-missing} new=${new_res:-missing}; run scripts/variant-stage.sh --platform ${PLATFORM}"
    missing=$((missing+1))
    continue
  fi
  old_kind="${old_res%%$'\t'*}"; old_file="${old_res#*$'\t'}"
  new_kind="${new_res%%$'\t'*}"; new_file="${new_res#*$'\t'}"
  backoff_key="$(pair_backoff_key "$old_build" "$old_kind" "$old_file" "$new_build" "$new_kind" "$new_file")"
  backoff_state="$(pair_backoff_state_path "$backoff_key")"
  input_signature="$(pair_input_signature "$old_file" "$new_file")"
  if pair_backoff_active "$backoff_state" "$old_build" "$new_build" "$input_signature"; then
    backoff=$((backoff+1))
    continue
  fi
  log "PAIR: ${old_ver}(${old_build})[$old_kind] -> ${new_ver}(${new_build})[$new_kind]"
  # Stage standalone component binaries that are absent from the dyld cache so
  # the diff engine can fingerprint them as a fallback.
  extract_failed=0
  extract_component_trees "$old_kind" "$old_file" "$old_build" "old" || extract_failed=1
  extract_component_trees "$new_kind" "$new_file" "$new_build" "new" || extract_failed=1
  # Stage bounded .app bundle executables named in explicit diff-images scopes.
  extract_app_bundle_binaries "$old_kind" "$old_file" "$old_build" "old" || extract_failed=1
  extract_app_bundle_binaries "$new_kind" "$new_file" "$new_build" "new" || extract_failed=1
  if [ "$extract_failed" -ne 0 ]; then
    failed=$((failed+1))
    log "WARN: ${PLATFORM} component extraction unavailable for pair ${old_build}->${new_build}; skipping diff until staging resources are healthy."
    continue
  fi
  DIFF_ARGS=(diff -old "$old_ver" -old-build "$old_build" -new "$new_ver" -new-build "$new_build" -platform "$PLATFORM")
  append_diff_args old "$old_kind" "$old_file"
  append_diff_args new "$new_kind" "$new_file"
  DIFF_ARGS+=(-work-dir "$WORKDIR" -max-leads 100 -top 100 -skip-if-current -min-free-gb "$MIN_FREE_RAM_GB" -max-rss-gb "$MAX_RSS_GB" -timeout "$DIFF_TIMEOUT" -auto-deadline)
  log_before="$(variant_log_bytes)"
  if run_diff_with_outer_deadline; then
    clear_pair_backoff "$backoff_state"
    record_pair_coverage "$old_ver" "$old_build" "$old_kind" "$old_file" "$new_ver" "$new_build" "$new_kind" "$new_file" || failed=$((failed+1))
    ran=$((ran+1))
    log "DONE: ${PLATFORM} variant-diff refreshed pair ${old_build}->${new_build}."
  else
    rc=$?
    log_after="$(variant_log_bytes)"
    if [ "$rc" = "124" ] || [ "$rc" = "125" ]; then
      record_no_progress_diff_failure "$backoff_state" "$old_build" "$new_build" "$input_signature"
    elif [ "${log_after:-0}" = "${log_before:-0}" ]; then
      record_no_progress_diff_failure "$backoff_state" "$old_build" "$new_build" "$input_signature"
    else
      clear_pair_backoff "$backoff_state"
    fi
    # Skip-and-continue: one pair whose built-in security image set does not
    # resolve in this platform's cache (e.g. an iOS cache lacking a macOS-shaped
    # image path, so appleworm-mem diff exits rc=1) must NOT abort the whole refresh.
    # Aborting on the first failing pair left every OLDER pair un-refreshed, so
    # those on-disk iOS leads files never received the merged LC_UUID pre-gate and
    # kept serving phantom cross-image pairs (loop defect, intervention 1784780218).
    # Record the failure and keep going; the pass only fails if NO pair succeeded.
    failed=$((failed+1))
    log "WARN: ${PLATFORM} appleworm-mem diff exited rc=$rc for pair ${old_build}->${new_build}; skipping to next pair."
  fi
done

leadcount="$(find "$WORKDIR/leads" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
log "DONE: ${PLATFORM} last-five variant refresh pass pairs_run=${ran} missing_pairs=${missing} failed_pairs=${failed} backoff_pairs=${backoff} cached_lead_files=${leadcount}."

# com.apple.kernel / .kext CVE rows are diffed by a SEPARATE engine
# (scripts/variant-kernel-diff.py over work/variant-kernel/<build>/ kernelcaches),
# not by the dyld-cache loop above (which stages only userspace Mach-Os). Before this
# step nothing on any cadence invoked that engine, so staged kernelcaches were never
# diffed and every core-xnu Kernel CVE row rotted at needs-diff/last_diffed=0 (orphaned
# between two pipelines -- source-request kernel-core-diff-orphaned-cve-2026-84602.md,
# 2026-09-25-kernel-func-diff-149035-core-xnu-cve-cluster-unattributable.md). Run the
# kernel scheduler here, in the same detached out-of-cycle refresher, right after the
# userspace pairs. It is manifest-driven, self-locks (work/${PLATFORM}-kernel-diff.lock),
# diffs each adjacent pair whose kernelcaches are staged, skips absent inputs as a soft
# blocker, and marks only the needs-diff rows a successful diff covers. It never aborts
# the refresh: a kernel-diff failure is logged and the userspace result stands.
KERNEL_DIFF_SCRIPT="$ROOT/scripts/variant-kernel-diff.py"
if [ -f "$KERNEL_DIFF_SCRIPT" ] && command -v python3 >/dev/null 2>&1; then
  log "KERNEL_DIFF: ${PLATFORM} running variant-kernel-diff scheduler over staged kernelcaches."
  if python3 "$KERNEL_DIFF_SCRIPT" --platform "$PLATFORM" >> "$ROOT/logs/variant-refresh.log" 2>&1; then
    log "DONE: ${PLATFORM} kernel variant-diff scheduler pass complete."
  else
    krc=$?
    log "WARN: ${PLATFORM} variant-kernel-diff scheduler exited rc=${krc}; userspace refresh result stands."
  fi
else
  log "KERNEL_DIFF_SKIP: ${PLATFORM} variant-kernel-diff.py or python3 unavailable; skipping kernel CVE diff."
fi

# Fail the pass only when at least one pair was attempted and EVERY attempt failed
# (a genuinely broken environment: missing ipsw tool, corrupt caches, no disk).
# A pass where some pairs succeeded, or where all pairs were merely missing inputs
# (missing>0, failed=0), is a healthy no-op and exits 0 so the LC_UUID pre-gate
# still lands on every pair that did resolve.
if [ "$failed" -gt 0 ] && [ "$ran" -eq 0 ]; then
  log "ERROR: ${PLATFORM} every attempted variant-diff pair failed (failed_pairs=${failed}); refresh unhealthy."
  exit 1
fi
