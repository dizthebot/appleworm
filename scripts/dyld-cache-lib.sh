#!/bin/bash
# Shared dyld shared-cache guards for variant staging/refresh scripts.

appleworm_dyld_cache_looks_complete() {
  local cache="${1:-}"
  [ -s "$cache" ] || return 1

  # ipsw trusts an adjacent addr2sym cache even when it is empty and may then
  # resolve symbols using stale/foreign state. Remove only the provably invalid
  # zero-byte sidecar before any staging/refresh caller admits this cache.
  # A populated sidecar is producer output and must remain untouched.
  if [ -f "$cache.a2s" ] && [ ! -s "$cache.a2s" ]; then
    rm -f "$cache.a2s" || return 1
  fi

  local dir base sub has_subcache
  dir="$(dirname "$cache")"
  base="$(basename "$cache")"
  has_subcache=0

  for sub in "$dir/$base".*; do
    [ -e "$sub" ] || continue
    [ -f "$sub" ] || continue
    case "$(basename "$sub")" in
      "$base.a2s"|"$base.appleworm-provenance.json")
        continue
        ;;
      "$base.01"*) return 0 ;;
    esac
    has_subcache=1
  done

  # Single-file caches are valid for older formats and tests. Modern split caches
  # must include the .01 code subcache; header + tail/data-only subcaches are a
  # truncated extraction that `ipsw` will later fail to parse.
  [ "$has_subcache" = "0" ]
}

appleworm_dyld_cache_provenance_matches() {
  local cache="${1:-}"
  local build="${2:-}"
  local sidecar actual_sha
  [ -n "$cache" ] || return 1
  [ -n "$build" ] || return 1
  sidecar="$cache.appleworm-provenance.json"
  [ -s "$sidecar" ] || return 1
  actual_sha="$(shasum -a 256 "$cache" 2>/dev/null | awk '{print $1}')"
  [ -n "$actual_sha" ] || return 1
  python3 - "$sidecar" "$build" "$actual_sha" <<'PY'
import json, sys
try:
    row = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    raise SystemExit(1)
expected, actual = sys.argv[2], sys.argv[3]
ok = row.get("build", "").strip().lower() == expected.strip().lower()
ok = ok and row.get("cache_sha256", "").strip().lower() == actual.lower()
raise SystemExit(0 if ok else 1)
PY
}

appleworm_find_complete_extracted_dyld_cache() {
  local work_dir="${1:-}"
  local build="${2:-}"
  local side_dir cache_dir cache_file

  [ -n "$work_dir" ] || return 1
  [ -n "$build" ] || return 1

  for side_dir in "$work_dir/new" "$work_dir/old"; do
    [ -d "$side_dir" ] || continue
    for cache_dir in "$side_dir"/${build}__*/; do
      [ -d "$cache_dir" ] || continue
      cache_dir="${cache_dir%/}"
      cache_file="$cache_dir/dyld_shared_cache_arm64e"
      if appleworm_dyld_cache_looks_complete "$cache_file" && appleworm_dyld_cache_provenance_matches "$cache_file" "$build"; then
        printf '%s\n' "$cache_file"
        return 0
      fi
    done
  done
  return 1
}

appleworm_stage_live_dyld_cache() {
  local live_cache="${1:-}"
  local work_dir="${2:-}"
  local build="${3:-}"
  local platform_label="${4:-MacOS}"
  local src_dir base out_dir tmp src dst count

  [ -n "$live_cache" ] || return 1
  [ -n "$work_dir" ] || return 1
  [ -n "$build" ] || return 1
  appleworm_dyld_cache_looks_complete "$live_cache" || return 1

  src_dir="$(dirname "$live_cache")"
  base="$(basename "$live_cache")"
  out_dir="$work_dir/new/${build}__${platform_label}"
  tmp="$work_dir/.${build}.live-dyld-stage.$$"
  rm -rf "$tmp"
  mkdir -p "$tmp"

  count=0
  for src in "$src_dir/$base"*; do
    [ -f "$src" ] || continue
    case "$(basename "$src")" in
      "$base"|"$base".*) ;;
      *) continue ;;
    esac
    dst="$tmp/$(basename "$src")"
    if ! cp -c "$src" "$dst" 2>/dev/null; then
      rm -f "$dst"
      cp "$src" "$dst" || {
        rm -rf "$tmp"
        return 1
      }
    fi
    chmod u+rw "$dst" 2>/dev/null || true
    count=$((count + 1))
  done

  if [ "$count" -eq 0 ] || ! appleworm_dyld_cache_looks_complete "$tmp/$base"; then
    rm -rf "$tmp"
    return 1
  fi

  mkdir -p "$out_dir"
  find "$out_dir" -maxdepth 1 -type f -name "${base}*" -delete
  mv "$tmp/$base"* "$out_dir"/ || {
    rm -rf "$tmp"
    return 1
  }
  rmdir "$tmp" 2>/dev/null || true
  local cache_sha sidecar_tmp
  cache_sha="$(shasum -a 256 "$out_dir/$base" | awk '{print $1}')" || return 1
  sidecar_tmp="$out_dir/.$base.appleworm-provenance.json.$$"
  printf '{"build":"%s","cache_sha256":"%s","source":"live-host"}\n' "$build" "$cache_sha" > "$sidecar_tmp" || return 1
  mv "$sidecar_tmp" "$out_dir/$base.appleworm-provenance.json" || return 1
  printf '%s\n' "$out_dir/$base"
}

# appleworm_component_tree_looks_staged reports whether a <build>__MacOS/components
# tree actually holds at least one staged standalone Mach-O. The completion
# marker alone is NOT evidence of staging: a side resolved from an
# already-extracted dyld cache (the IPSW was deleted to reclaim disk) skips
# extraction entirely yet still writes the marker, which pins the tree "done" at
# zero files forever. Every standalone-component variant diff on that side
# (/usr/sbin/*, /usr/libexec/*, .xpc helper executables) then exits 0 with an
# empty artifact, which is indistinguishable from "no semantic change".
appleworm_component_tree_looks_staged() {
  local out_dir="${1:-}"
  local required_kind="${2:-any}"
  [ -n "$out_dir" ] || return 1
  [ -d "$out_dir" ] || return 1
  case "$required_kind" in
    any) find "$out_dir" -type f ! -name '.components_extracted*' -print -quit 2>/dev/null | grep -q . ;;
    policy) find "$out_dir" -type f \( -name '*.sb' -o -name '*.conf' \) -print -quit 2>/dev/null | grep -q . ;;
    *) return 1 ;;
  esac
}

appleworm_ipsw_guard_log() {
  if type log >/dev/null 2>&1; then
    log "$*"
  else
    echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*"
  fi
}

appleworm_sysctl_int() {
  local name="${1:-}"
  local default="${2:-0}"
  local out
  out="$(sysctl -n "$name" 2>/dev/null || true)"
  case "$out" in
    ''|*[!0-9]*) printf '%s\n' "$default" ;;
    *) printf '%s\n' "$out" ;;
  esac
}

appleworm_memory_pressure_level() {
  # kern.memorystatus_vm_pressure_level: 1 normal, 2 warning, 4 critical.
  appleworm_sysctl_int kern.memorystatus_vm_pressure_level 1
}

appleworm_available_ram_gb() {
  local out
  out="$(vm_stat 2>/dev/null || true)"
  if [ -n "$out" ]; then
    printf '%s\n' "$out" | awk '
      /page size of/ {
        for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) ps = $i
      }
      /Pages free/ { f = $3 }
      /Pages inactive/ { ia = $3 }
      /Pages speculative/ { sp = $3 }
      /Pages purgeable/ { pu = $3 }
      END {
        gsub(/\./, "", f); gsub(/\./, "", ia); gsub(/\./, "", sp); gsub(/\./, "", pu)
        if (!ps) ps = 16384
        printf "%d\n", (f + ia + sp + pu) * ps / 1073741824
      }'
    return 0
  fi
  # Non-macOS test hosts do not expose vm_stat; do not block unit tests there.
  printf '999\n'
}

appleworm_ram_ge() {
  awk -v free="${1:-0}" -v floor="${2:-0}" 'BEGIN { exit ((free + 0) >= (floor + 0)) ? 0 : 1 }'
}

appleworm_pause_mlx_for_ipsw() {
  local root="${1:-$(pwd)}"
  local pausef
  [ "${APPLEWORM_IPSW_GUARD_PAUSE_MLX:-1}" = "1" ] || return 0
  pausef="${APPLEWORM_MLX_PAUSE_FILE:-$root/data/APPLEWORM_MLX_PAUSED}"
  if [ ! -f "$pausef" ]; then
    mkdir -p "$(dirname "$pausef")"
    printf 'ipsw-stage %s pid=%s\n' "$(date -u +%FT%TZ)" "$$" > "$pausef"
    APPLEWORM_IPSW_GUARD_MLX_PAUSED=1
    appleworm_ipsw_guard_log "pausing MLX on-demand via $pausef."
  fi
  if [ -x "$root/scripts/mlx-server.sh" ] && [ "$("$root/scripts/mlx-server.sh" status 2>/dev/null || true)" = "up" ]; then
    appleworm_ipsw_guard_log "stopping MLX server for ipsw memory headroom."
    if "$root/scripts/mlx-server.sh" stop >/dev/null 2>&1; then
      APPLEWORM_IPSW_GUARD_MLX_STOPPED=1
    else
      appleworm_ipsw_guard_log "WARN: MLX stop failed; continuing with memory-pressure wait."
    fi
  fi
}

appleworm_release_ipsw_heavy() {
  local root="${1:-$(pwd)}"
  local pausef
  pausef="${APPLEWORM_MLX_PAUSE_FILE:-$root/data/APPLEWORM_MLX_PAUSED}"
  if [ "${APPLEWORM_IPSW_GUARD_MLX_PAUSED:-0}" = "1" ]; then
    rm -f "$pausef" 2>/dev/null || true
    APPLEWORM_IPSW_GUARD_MLX_PAUSED=0
  fi
  if [ "${APPLEWORM_IPSW_GUARD_MLX_STOPPED:-0}" = "1" ] && [ -x "$root/scripts/mlx-server.sh" ]; then
    "$root/scripts/mlx-server.sh" ensure >/dev/null 2>&1 || true
    APPLEWORM_IPSW_GUARD_MLX_STOPPED=0
  fi
}

appleworm_prepare_ipsw_heavy() {
  local root="${1:-$(pwd)}"
  local label="${2:-ipsw}"
  local floor="${APPLEWORM_IPSW_MIN_FREE_RAM_GB:-12}"
  local wait_secs="${APPLEWORM_IPSW_PRESSURE_WAIT_SECS:-900}"
  local poll_secs="${APPLEWORM_IPSW_PRESSURE_POLL_SECS:-15}"
  local waited=0
  local level free pressure_ok

  appleworm_pause_mlx_for_ipsw "$root"
  while :; do
    level="$(appleworm_memory_pressure_level)"
    free="$(appleworm_available_ram_gb)"
    pressure_ok=1
    if [ "${APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL:-1}" = "1" ] && [ "${level:-1}" -ge 2 ]; then
      pressure_ok=0
    fi
    if [ "$pressure_ok" = "1" ] && appleworm_ram_ge "$free" "$floor"; then
      appleworm_ipsw_guard_log "memory headroom OK before ${label}: level=${level} free=${free}GB floor=${floor}GB."
      return 0
    fi
    if [ "$waited" -ge "$wait_secs" ]; then
      appleworm_ipsw_guard_log "DEFER: memory pressure before ${label}: level=${level} free=${free}GB floor=${floor}GB waited=${waited}s."
      return 1
    fi
    appleworm_ipsw_guard_log "waiting memory headroom before ${label}: level=${level} free=${free}GB floor=${floor}GB waited=${waited}/${wait_secs}s."
    sleep "$poll_secs"
    waited=$((waited + poll_secs))
  done
}
