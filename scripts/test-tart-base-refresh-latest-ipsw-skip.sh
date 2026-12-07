#!/bin/bash
# registry_source_allowed must skip a mutable :latest registry source when a host-exact IPSW for
# the target build is already present, so a brand-new-beta refresh uses the deterministic packer
# rung instead of pulling and re-verifying :latest (a wasted cycle, observed 2026-11-12 when the
# host auto-updated to 27.3/26C5035r which had no host-exact cirruslabs tag yet). When no IPSW is
# present the prior behaviour (allow :latest) must be preserved, and a host-exact tag is never
# skipped.
set -uo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
SRC="$ROOT/scripts/tart-base-refresh.sh"
FN="$(awk '/^registry_source_allowed\(\) \{/{p=1} p{print} p&&/^\}/{exit}' "$SRC")"

allowed() { # args: ALLOW_LATEST version build ipsw_present source
  (
    log() { :; }
    ALLOW_LATEST_REGISTRY="$1"; version="$2"; build="$3"; _ipsw="$4"
    find_ipsw() { [ "$_ipsw" = "1" ] && { printf '/fake.ipsw\n'; return 0; }; return 1; }
    eval "$FN"
    registry_source_allowed "$5"
  )
}

fail() { echo "FAIL: $1"; exit 1; }

# :latest + host-exact IPSW present -> SKIP (return 1)
allowed 1 27.3 26C5035r 1 "ghcr.io/x/base:latest" && fail ":latest must be skipped when a host-exact IPSW is present"
# :latest + NO IPSW -> ALLOWED (return 0), prior behaviour preserved
allowed 1 27.3 26C5035r 0 "ghcr.io/x/base:latest" || fail ":latest must be allowed when no host-exact IPSW is present"
# :latest with ALLOW_LATEST=0 -> SKIP regardless of IPSW
allowed 0 27.3 26C5035r 0 "ghcr.io/x/base:latest" && fail ":latest must be skipped when ALLOW_LATEST!=1"
# host-exact tag -> always ALLOWED even with IPSW present
allowed 1 27.3 26C5035r 1 "ghcr.io/x/base:27.3-26C5035r" || fail "a host-exact tag must never be skipped"
# :latest but version/build unset -> degrade to allowed (no skip)
allowed 1 "" "" 1 "ghcr.io/x/base:latest" || fail ":latest must stay allowed when version/build are unset"

echo "PASS"
