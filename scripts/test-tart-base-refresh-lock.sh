#!/bin/bash
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/ipsw" "$TMP/locks"
mkdir -p "$TMP/root/scripts"
cp "$ROOT/scripts/packer-stall-guard.sh" "$TMP/root/scripts/packer-stall-guard.sh"
blocker="$ROOT/work/tart-base-refresh.blocker.json"
blocker_hash() {
  if [ -f "$blocker" ]; then
    shasum -a 256 "$blocker" | awk '{print $1}'
  else
    printf '%s\n' missing
  fi
}
blocker_before="$(blocker_hash)"
cat >"$TMP/bin/tart" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"
exit 1
EOF
chmod +x "$TMP/bin/tart"
cat >"$TMP/bin/appleworm-mem" <<'EOF'
#!/bin/bash
if [ "${1:-}" = lab-resources ]; then
  case " $* " in
    *' -sip-on-base '*) printf '%s\n' macos-old-sipon ;;
    *' -sip-off-base '*) printf '%s\n' macos-old-sipoff ;;
  esac
fi
EOF
chmod +x "$TMP/bin/appleworm-mem"
run_lock="$TMP/locks/refresh.lock.d"
mkdir "$run_lock"
printf '%s\n' "$$" >"$run_lock/owner.pid"
: >"$TMP/tart.calls"
set +e
PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw" APPLEWORM_TART_BASE_REFRESH_RUN_LOCKDIR="$run_lock" APPLEWORM_TART_BASE_REFRESH_COOLDOWN_SEC=0 APPLEWORM_TEST_TART_CALLS="$TMP/tart.calls" bash "$ROOT/scripts/tart-base-refresh.sh" --force >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 75 ] || { echo "expected concurrent refresh to exit 75, got $rc" >&2; exit 1; }
[ ! -s "$TMP/tart.calls" ] || { echo "concurrent refresh reached Tart mutation/probe" >&2; exit 1; }
printf '%s\n' 99999999 >"$run_lock/owner.pid"
: >"$TMP/tart.calls"
set +e
PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw" APPLEWORM_TART_BASE_REFRESH_RUN_LOCKDIR="$run_lock" APPLEWORM_TART_BASE_REFRESH_COOLDOWN_SEC=0 APPLEWORM_TEST_TART_CALLS="$TMP/tart.calls" bash "$ROOT/scripts/tart-base-refresh.sh" --force >/dev/null 2>&1
stale_rc=$?
set -e
[ "$stale_rc" -ne 75 ] || { echo "stale refresh owner was not reclaimed" >&2; exit 1; }
blocker_after="$(blocker_hash)"
[ "$blocker_after" = "$blocker_before" ] || { echo "lock regression mutated the live Tart blocker" >&2; exit 1; }
echo "tart base refresh pass-lock tests passed"
