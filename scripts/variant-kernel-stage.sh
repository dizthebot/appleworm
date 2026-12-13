#!/bin/bash
# Stage kernelcache inputs for the latest-five variant lane on macOS, iOS, or iPadOS.
# Complements variant-stage.sh / variant-refresh.sh (dyld shared-cache diffs).
# Kernel/File System/Wi-Fi CVE rows need kernelcache inputs.

set -u
cd "$(dirname "$0")/.." || exit 1

ROOT="$(pwd)"
. "$ROOT/scripts/dyld-cache-lib.sh"
. "$ROOT/scripts/appleworm-mem-bin-lib.sh"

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
      DEST_ROOT="${APPLEWORM_MACOS_KERNEL_ROOT:-$ROOT/work/variant-kernel}"
      IPSW_ROOT="${APPLEWORM_MACOS_IPSW_ROOT:-$HOME/ipsw-macos}"
      IPSW_FALLBACK_ROOTS=("$HOME"/ipsw-macos*)
      LOCKDIR="$ROOT/work/macos-kernel-stage.lock"
      LOG="$ROOT/logs/macos-kernel-stage.log"
      MIN_FREE_DISK_GB="${APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB:-50}"
      LIVE_BUILD="$(sw_vers -buildVersion 2>/dev/null || true)"
      USE_LIVE=1
      ;;
    ios)
      TARGETS="$ROOT/data/intel/ios_variant_targets.json"
      DEST_ROOT="${APPLEWORM_IOS_KERNEL_ROOT:-$ROOT/work/variant-kernel-ios}"
      IPSW_ROOT="${APPLEWORM_IOS_IPSW_ROOT:-$HOME/ipsw-ios}"
      IPSW_FALLBACK_ROOTS=("$HOME/ipsw-ios")
      LOCKDIR="$ROOT/work/ios-kernel-stage.lock"
      LOG="$ROOT/logs/ios-kernel-stage.log"
      MIN_FREE_DISK_GB="${APPLEWORM_IOS_KERNEL_STAGE_MIN_FREE_GB:-50}"
      LIVE_BUILD=""
      USE_LIVE=0
      ;;
    ipados)
      TARGETS="$ROOT/data/intel/ipados_variant_targets.json"
      DEST_ROOT="${APPLEWORM_IPADOS_KERNEL_ROOT:-$ROOT/work/variant-kernel-ipados}"
      IPSW_ROOT="${APPLEWORM_IPADOS_IPSW_ROOT:-$HOME/ipsw-ipados}"
      IPSW_FALLBACK_ROOTS=("$HOME/ipsw-ipados")
      LOCKDIR="$ROOT/work/ipados-kernel-stage.lock"
      LOG="$ROOT/logs/ipados-kernel-stage.log"
      MIN_FREE_DISK_GB="${APPLEWORM_IPADOS_KERNEL_STAGE_MIN_FREE_GB:-50}"
      LIVE_BUILD=""
      USE_LIVE=0
      ;;
    *)
      echo "ERROR: unknown platform '$PLATFORM'; expected macos|ios|ipados" >&2
      exit 2
      ;;
  esac
}
configure_platform

TARGET_LINES_FILE=""
BLOCKED_FILE=""

log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*"; }

resolve_ipsw() {
	version="$1"
	build="$2"
	device="${3:-}"
	local globs=()
	if [ "$PLATFORM" = "macos" ]; then
		globs+=("UniversalMac_${version}_${build}_Restore.ipsw")
	elif [ "$PLATFORM" = "ios" ]; then
		[ -n "$device" ] && globs+=("${device}_${version}_${build}_Restore.ipsw")
		globs+=("iPhone*_${version}_${build}_Restore.ipsw")
	else
		[ -n "$device" ] && globs+=("${device}_${version}_${build}_Restore.ipsw")
		globs+=("iPad*_${version}_${build}_Restore.ipsw")
	fi
	local bases=("$IPSW_ROOT" "$IPSW_ROOT/$version" "$IPSW_ROOT/$build")
	local fallback
	for fallback in "${IPSW_FALLBACK_ROOTS[@]}"; do
		bases+=("$fallback" "$fallback/$version" "$fallback/$build")
	done
	local glob
	for glob in "${globs[@]}"; do
		for base in "${bases[@]}"; do
			[ -e "$base" ] || continue
			# shellcheck disable=SC2086
			for candidate in "$base"/$glob; do
				[ -f "$candidate" ] || continue
				printf '%s\n' "$candidate"
				return 0
			done
		done
	done
	return 1
}

kernelcache_path() {
  dir="$1"
  find "$dir" \( -type f -o -type l \) \( -name 'kernelcache.release*' -o -name '*.kc' -o -name 'kernel.live' \) -print -quit 2>/dev/null
}

kernelcache_candidates() {
  dir="$1"
  [ -d "$dir" ] || return 0
  find "$dir" \( -type f -o -type l \) \( -name 'kernelcache.release*' -o -name '*.kc' -o -name 'kernel.live' \) -print 2>/dev/null
}

kernel_file_type() {
  file -bL "$1" 2>/dev/null || true
}

kernel_file_is_arm64() {
  local type
  type="$(kernel_file_type "$1")"
  printf '%s\n' "$type" | grep -Eqi 'Mach-O 64-bit' || return 1
  printf '%s\n' "$type" | grep -Eqi '(^|[^A-Za-z0-9_])arm64e?([^A-Za-z0-9_]|$)'
}

kernelcache_matches_platform() {
  local candidate="$1"
  case "$PLATFORM" in
    macos)
      case "$candidate" in
        *__iPhone*|*__iPad*) return 1 ;;
      esac
      ;;
    ios)
      case "$candidate" in
        *__iPad*) return 1 ;;
      esac
      ;;
    ipados)
      case "$candidate" in
        *__iPhone*) return 1 ;;
      esac
      ;;
  esac
  return 0
}

valid_kernelcache_path() {
  local dir="$1"
  local candidate
  while IFS= read -r candidate; do
    if kernelcache_matches_platform "$candidate" && kernel_file_is_arm64 "$candidate"; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done < <(kernelcache_candidates "$dir")
  return 1
}

has_kernelcache() {
  dir="$1"
  [ -n "$(kernelcache_path "$dir")" ]
}

has_valid_kernelcache() {
  dir="$1"
  candidate="$(valid_kernelcache_path "$dir" || true)"
  [ -n "$candidate" ] || return 1
}

stage_live_candidate() {
  local src="$1"
  local dst="$2"
  local label="$3"
  [ -s "$src" ] || return 1
  if ! kernel_file_is_arm64 "$src"; then
    log "SKIP: ${label} ${src} is not arm64/arm64e ($(kernel_file_type "$src"))."
    return 1
  fi
  ln -sf "$src" "$dst"
}

stage_preboot_kernelcaches() {
  local out="$1"
  local staged=0
  local src name dst tmp
  command -v ipsw >/dev/null 2>&1 || return 1
  appleworm_prepare_ipsw_heavy "$ROOT" "${PLATFORM} live preboot kernelcache extract" || return 1
  for src in /System/Volumes/Preboot/*/restore/kernelcache.release*; do
    [ -s "$src" ] || continue
    name="$(basename "$src")"
    dst="$out/$name"
    tmp="$out/.${name}.tmp.$$"
    rm -f "$tmp"
    if ipsw img4 im4p extract --output "$tmp" "$src" >> "$LOG" 2>&1 && kernel_file_is_arm64 "$tmp"; then
      mv -f "$tmp" "$dst"
      staged=$((staged+1))
    else
      rm -f "$tmp"
    fi
  done
  [ "$staged" -gt 0 ]
}

stage_live_kernel() {
  local build="$1"
  local out="$DEST_ROOT/$build"
  mkdir -p "$out"
  rm -f "$out/kernel.live" "$out/BootKernelExtensions.kc" "$out/SystemKernelExtensions.kc"
  stage_preboot_kernelcaches "$out" || true
  stage_live_candidate /System/Library/Kernels/kernel "$out/kernel.live" "live kernel" || true
  stage_live_candidate /System/Library/KernelCollections/BootKernelExtensions.kc "$out/BootKernelExtensions.kc" "live BootKernelExtensions" || true
  stage_live_candidate /System/Library/KernelCollections/SystemKernelExtensions.kc "$out/SystemKernelExtensions.kc" "live SystemKernelExtensions" || true
  has_valid_kernelcache "$out"
}

REMOTE_TMP=""
MEM_BIN="${APPLEWORM_MEM:-$ROOT/bin/appleworm-mem}"
REMOTE_EXTRACT_ENABLED="${APPLEWORM_KERNEL_REMOTE_EXTRACT:-1}"
REMOTE_EXTRACT_DEADLINE_SEC="${APPLEWORM_KERNEL_REMOTE_EXTRACT_DEADLINE_SEC:-900}"

# No locally staged restore IPSW: pull only the kernelcaches from the restore IPSW on Apple's CDN
# (`ipsw extract --remote --kernel`, ~1.5GB temp, no full download) and install every platform-valid board
# kernelcache, the same set and $out/<board dir>/ layout a local extraction keeps. The URL comes from the Go resolver, the single AppleDB parser.
# Returns 0 staged, 1 not resolvable (caller logs MISSING), 2 extract failed, 3 deferred on host resources.
remote_extract_kernel() {
  local version="$1" build="$2" device="$3" out="$4"
  local url resolve_err reason rc cand rel
  [ "$REMOTE_EXTRACT_ENABLED" = "1" ] || return 1
  command -v ipsw >/dev/null 2>&1 || return 1
  appleworm_mem_bin_ready "$MEM_BIN" || return 1
  resolve_err="$ROOT/work/kernel-remote-resolve.$$"
  url="$("$MEM_BIN" variant-ipsw-url -platform "$PLATFORM" -build "$build" -version "$version" ${device:+-device "$device"} 2>"$resolve_err")"
  rc=$?
  if [ "$rc" -ne 0 ] || [ -z "$url" ]; then
    reason="$(sed -n 's/.*reason=\([a-z-]*\).*/\1/p' "$resolve_err" | head -1)"
    rm -f "$resolve_err"
    log "REMOTE_EXTRACT: unresolved ${PLATFORM} ${version} (${build}) reason=${reason:-resolver-exit-$rc}"
    return 1
  fi
  rm -f "$resolve_err"
  FREE_GB="$(free_disk_gb)"
  if [ "${FREE_GB:-0}" -lt "$KERNEL_EXTRACT_MIN_FREE_GB" ]; then
    mark_blocked "$version" "$build" "disk-floor"
    log "DEFER: free ${FREE_GB}GB below hard kernel-extract floor ${KERNEL_EXTRACT_MIN_FREE_GB}GB before remote ${version}."
    return 3
  fi
  if [ "$PRESSURE_BLOCKED" = 1 ]; then
    mark_blocked "$version" "$build" "memory-pressure"
    log "DEFER: memory pressure already deferred pass; ${version} (${build}) remote kernelcache not extracted."
    return 3
  fi
  if ! appleworm_prepare_ipsw_heavy "$ROOT" "${PLATFORM} ${version} (${build}) remote kernelcache extract"; then
    PRESSURE_BLOCKED=1
    mark_blocked "$version" "$build" "memory-pressure"
    return 3
  fi
  REMOTE_TMP="$ROOT/work/kernel-remote.$$.${build}"
  rm -rf "$REMOTE_TMP"
  mkdir -p "$REMOTE_TMP"
  log "REMOTE_EXTRACT: ${PLATFORM} ${version} (${build}) kernelcaches from $url -> $out"
  if "$ROOT/scripts/bounded-command.sh" --deadline "$REMOTE_EXTRACT_DEADLINE_SEC" -- \
      ipsw extract --remote --kernel --output "$REMOTE_TMP" "$url" >> "$LOG" 2>&1; then
    # Install every platform-valid board kernelcache, exactly the set a local-IPSW extraction keeps:
    # variant-kernel-diff.py pairs old/new by fileset overlap across ALL candidates, so a single
    # directory-order-dependent board per build could leave two remotely staged builds with no
    # same-device pair. Other-platform boards (iPhone/iPad) are dropped with the temp dir.
    local installed=0
    while IFS= read -r cand; do
      if kernelcache_matches_platform "$cand" && kernel_file_is_arm64 "$cand"; then
        rel="${cand#"$REMOTE_TMP"/}"
        mkdir -p "$out/$(dirname "$rel")"
        mv -f "$cand" "$out/$rel" && installed=$((installed + 1))
      fi
    done < <(kernelcache_candidates "$REMOTE_TMP")
    if [ "$installed" -gt 0 ] && has_valid_kernelcache "$out"; then
      rm -rf "$REMOTE_TMP"; REMOTE_TMP=""
      return 0
    fi
  fi
  rm -rf "$REMOTE_TMP"; REMOTE_TMP=""
  return 2
}

cleanup() {
  [ -n "$REMOTE_TMP" ] && rm -rf "$REMOTE_TMP"
  [ -n "$TARGET_LINES_FILE" ] && rm -f "$TARGET_LINES_FILE"
  [ -n "$BLOCKED_FILE" ] && rm -f "$BLOCKED_FILE"
  appleworm_release_ipsw_heavy "$ROOT"
  rmdir "$LOCKDIR" 2>/dev/null
}

mkdir -p "$DEST_ROOT" "$ROOT/work" "$ROOT/logs"
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  log "another ${PLATFORM}-kernel-stage holds $LOCKDIR; no-op."
  exit 0
fi
trap cleanup EXIT

if [ ! -s "$TARGETS" ]; then
  log "ABORT: missing $TARGETS"
  exit 1
fi

# Same defect class scripts/variant-stage.sh carried: a resource floor that `exit 0`s reports
# the pass as successful, so scripts/variant-autostage.sh logs OK for a lane that staged nothing
# and the block never reaches doctor/self-audit. Type the block instead and exit non-zero.
free_disk_gb() { df -g /System/Volumes/Data | tail -1 | awk '{print $4}'; }
mark_blocked() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$BLOCKED_FILE"; }

PRESSURE_BLOCKED=0
KERNEL_EXTRACT_MIN_FREE_GB="${APPLEWORM_KERNEL_EXTRACT_MIN_FREE_GB:-5}"
BLOCKED_FILE="$ROOT/work/${PLATFORM}-kernel-stage-blocked.$$"
BLOCKED_MARKER="$ROOT/work/variant-kernel-stage-blocked-${PLATFORM}.json"
: > "$BLOCKED_FILE"

FREE_GB="$(free_disk_gb)"
if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
	log "ADMIT: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB; only extracting already-staged local IPSWs so raw restore images can become reclaimable."
fi

TARGET_LINES_FILE="$ROOT/work/${PLATFORM}-kernel-target-lines.$$"
if ! python3 - "$TARGETS" > "$TARGET_LINES_FILE" <<'PY'
import json, sys
# Every manifest row, not a hardcoded newest-N slice. AGENTS.md forbids hardcoded build lists,
# and the slice made the kernelcache lane structurally unable to see any build that typed
# variant demand (scripts/variant-demand-stage.sh) appended for an older CVE fix window. Walking
# a row whose IPSW is not staged costs one glob and logs MISSING, so the wider walk is cheap.
rows = json.load(open(sys.argv[1]))
for row in rows:
    print("\t".join([row.get("version", ""), row.get("build", ""), row.get("title", ""), row.get("device", "")]))
PY
then
  log "ERROR: failed parse $TARGETS"
  exit 1
fi

staged=0
missing=0
failed=0
while IFS=$'\t' read -r version build title device; do
  [ -n "$version" ] || continue
  [ -n "$build" ] || continue
  out="$DEST_ROOT/$build"

  if has_valid_kernelcache "$out"; then
    log "OK: ${PLATFORM} ${version} (${build}) kernelcache already staged in $out"
    staged=$((staged+1))
    continue
  fi
  if has_kernelcache "$out"; then
    log "INVALID: ${PLATFORM} ${version} (${build}) kernelcache exists but is not arm64/arm64e; restaging required from IPSW."
  fi

  if [ "$USE_LIVE" = "1" ] && [ "$build" = "$LIVE_BUILD" ]; then
    if stage_live_kernel "$build"; then
      log "OK: ${PLATFORM} ${version} (${build}) live kernel/KC staged in $out"
      staged=$((staged+1))
    else
      log "MISSING: ${PLATFORM} ${version} (${build}) live kernel/KC paths unavailable."
      missing=$((missing+1))
    fi
    continue
  fi

  ipsw="$(resolve_ipsw "$version" "$build" "$device" || true)"
  if [ -z "$ipsw" ]; then
    remote_rc=1
    remote_extract_kernel "$version" "$build" "$device" "$out" && remote_rc=0 || remote_rc=$?
    case "$remote_rc" in
      0)
        log "DONE: staged ${PLATFORM} kernelcache ${version} (${build}) via remote restore IPSW"
        staged=$((staged+1))
        ;;
      2)
        log "ERROR: ${PLATFORM} remote kernelcache extract failed ${version} (${build}); see $LOG"
        failed=$((failed+1))
        ;;
      3) ;;
      *)
        log "MISSING: ${PLATFORM} ${version} (${build}) no staged IPSW."
        missing=$((missing+1))
        ;;
    esac
    continue
  fi

	FREE_GB="$(free_disk_gb)"
	if [ "${FREE_GB:-0}" -lt "$KERNEL_EXTRACT_MIN_FREE_GB" ]; then
		mark_blocked "$version" "$build" "disk-floor"
		log "DEFER: free ${FREE_GB}GB below hard kernel-extract floor ${KERNEL_EXTRACT_MIN_FREE_GB}GB before ${version}."
		continue
	fi
	if [ "${FREE_GB:-0}" -lt "$MIN_FREE_DISK_GB" ]; then
		log "ADMIT: free ${FREE_GB}GB below disk floor ${MIN_FREE_DISK_GB}GB before ${version}; extracting existing IPSW to unlock raw-IPSW retention."
	fi

	mkdir -p "$out"
  log "EXTRACT: ${PLATFORM} ${version} (${build}) kernelcache from $ipsw -> $out"
  if [ "$PRESSURE_BLOCKED" = 1 ]; then
    mark_blocked "$version" "$build" "memory-pressure"
    log "DEFER: memory pressure already deferred this pass; ${version} (${build}) kernelcache not extracted."
    continue
  fi
  if ! appleworm_prepare_ipsw_heavy "$ROOT" "${PLATFORM} ${version} (${build}) kernelcache extract"; then
    PRESSURE_BLOCKED=1
    mark_blocked "$version" "$build" "memory-pressure"
    continue
  fi
  if ipsw extract --kernel --output "$out" "$ipsw" >> "$LOG" 2>&1 && has_valid_kernelcache "$out"; then
    log "DONE: staged ${PLATFORM} kernelcache ${version} (${build})"
    staged=$((staged+1))
  else
    # Partial-success tolerance: a single unextractable IPSW must not discard the builds that
    # did extract, so count it and report at the end instead of aborting the manifest walk.
    log "ERROR: ${PLATFORM} kernelcache extract failed ${version} (${build}); see $LOG"
    failed=$((failed+1))
  fi
done < "$TARGET_LINES_FILE"

BLOCKED_COUNT=0
if [ -s "$BLOCKED_FILE" ]; then
  BLOCKED_COUNT="$(wc -l < "$BLOCKED_FILE" | tr -d ' ')"
fi

if [ "${BLOCKED_COUNT:-0}" -gt 0 ]; then
  FREE_GB="$(free_disk_gb)"
  if ! APPLEWORM_BLOCK_LANE="variant-kernel-stage" APPLEWORM_BLOCK_PLATFORM="$PLATFORM" \
       APPLEWORM_BLOCK_FREE_GB="${FREE_GB:-0}" APPLEWORM_BLOCK_FLOOR_GB="$MIN_FREE_DISK_GB" \
       APPLEWORM_BLOCK_LOG="$LOG" \
       python3 "$ROOT/scripts/variant_stage_blocked_marker.py" "$BLOCKED_FILE" "$BLOCKED_MARKER"; then
    log "ERROR: failed to write blocked marker $BLOCKED_MARKER"
  fi
  log "BLOCKED: ${PLATFORM} kernelcache staging left ${BLOCKED_COUNT} build(s) unextracted on host resources (free ${FREE_GB}GB, floor ${MIN_FREE_DISK_GB}GB); marker $BLOCKED_MARKER"
else
  rm -f "$BLOCKED_MARKER"
fi

log "DONE: ${PLATFORM} kernelcache staging pass staged=${staged} missing=${missing} failed=${failed} blocked=${BLOCKED_COUNT}."

if [ "$failed" -gt 0 ] || [ "${BLOCKED_COUNT:-0}" -gt 0 ]; then
  exit 1
fi
