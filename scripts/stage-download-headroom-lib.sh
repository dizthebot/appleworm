#!/bin/bash
# Download-headroom helper shared by the restore-IPSW stagers (variant-stage.sh and
# tart-restore-stage.sh; sourced, no side effects on load).
#
# Root cause this closes: both stagers compared free disk to the floor and ignored the size of
# the file about to be written. Two ~26GB macOS restore images started at ~80GB free, each
# passed a 50GB floor, and free then fell to ~31GB, starving the hunter's VM runs. A download
# may only start when free still covers floor + the image + its extraction scratch. This is the
# rule the full-installer stage already applies (ensureFullInstallerPackageDisk in
# cmd/appleworm-mem: floor + 2x package, i.e. package + equal expand scratch), kept in step here.
# On a resume only the REMAINING bytes are counted (the partial already left free), so the
# scratch term is slightly low there; resumes are also floor-authorised by their caller.

# stage_download_estimate_gb <platform>
# Fallback size when the CDN will not answer a HEAD. Env-overridable per platform.
stage_download_estimate_gb() {
  case "$1" in
    ios) echo "${APPLEWORM_IOS_IPSW_EST_GB:-12}" ;;
    ipados) echo "${APPLEWORM_IPADOS_IPSW_EST_GB:-12}" ;;
    *) echo "${APPLEWORM_MACOS_IPSW_EST_GB:-30}" ;;
  esac
}

# stage_download_expected <url> <platform> [partial_path]
# Prints "<gb> <source>": the GB still to be written, rounded UP, and where it came from
# (content-length | estimate). Content-Length comes from the LAST header of a followed HEAD
# chain. Bytes already in <partial_path> are not reserved twice (free already excludes them).
stage_download_expected() {
  local url="${1:-}" platform="${2:-macos}" partial="${3:-}"
  local gib=1073741824 total="" source="estimate" hdrs="" have=0 est
  if [ -n "$url" ]; then
    if hdrs="$(curl -fsIL --max-time 20 "$url" 2>/dev/null)"; then
      total="$(printf '%s\n' "$hdrs" | tr -d '\r' | awk 'tolower($1)=="content-length:" {v=$2} END{print v}')"
    fi
    case "$total" in
      ''|*[!0-9]*) total="" ;;
      *) [ "$total" -gt 0 ] 2>/dev/null && source="content-length" || total="" ;;
    esac
  fi
  if [ -z "$total" ]; then
    est="$(stage_download_estimate_gb "$platform")"
    case "$est" in ''|*[!0-9]*) est=30 ;; esac
    total=$((est * gib))
  fi
  if [ -n "$partial" ] && [ -f "$partial" ]; then
    have="$(wc -c <"$partial" | tr -d ' ')"
    case "$have" in ''|*[!0-9]*) have=0 ;; esac
  fi
  if [ "$have" -ge "$total" ]; then total=0; else total=$((total - have)); fi
  echo "$(((total + gib - 1) / gib)) $source"
}

# stage_download_required_gb <expected_gb> <floor_gb>
# floor + download + equal extraction scratch (same 2x factor as the full-installer stage).
stage_download_required_gb() { echo $(($2 + 2 * $1)); }

# stage_download_headroom_ok <free_gb> <expected_gb> <floor_gb>
# Succeeds when free covers stage_download_required_gb.
stage_download_headroom_ok() { [ "$1" -ge "$(stage_download_required_gb "$2" "$3")" ]; }
