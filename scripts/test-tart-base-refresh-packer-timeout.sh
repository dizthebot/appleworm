#!/bin/bash
# Paired timeout coverage for Packer-driven Tart refresh rungs.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/root/work" "$TMP/root/logs" "$TMP/root/scripts" "$TMP/bin" "$TMP/home"
: >"$TMP/root/scripts/tart-sipoff-recovery.pkr.hcl"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/root/scripts/bounded-command.sh"
cp "$ROOT/scripts/packer-stall-guard.sh" "$TMP/root/scripts/packer-stall-guard.sh"
chmod +x "$TMP/root/scripts/bounded-command.sh"
awk '/^acquire_run_lock \|\| exit/ { exit } { print }' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/refresh-functions.sh"

cat >"$TMP/bin/tart" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"
exit 0
EOF
chmod +x "$TMP/bin/tart"

cat >"$TMP/bin/appleworm-mem" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "$TMP/bin/appleworm-mem"

cat >"$TMP/bin/packer" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$APPLEWORM_TEST_PACKER_CALLS"
case "${1:-}" in
  init) exit 0 ;;
  build)
    sleep 30
    exit 1
    ;;
esac
exit 1
EOF
chmod +x "$TMP/bin/packer"

blocker_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get(sys.argv[2],""))' \
    "$TMP/root/work/tart-base-refresh.blocker.json" "$1"
}

set +e
(
  export PATH="$TMP/bin:/usr/bin:/bin:/usr/sbin:/sbin"
  export HOME="$TMP/home" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks" APPLEWORM_TEST_TART_CALLS="$TMP/tart.calls"
  export APPLEWORM_TEST_PACKER_CALLS="$TMP/packer.calls"
  export APPLEWORM_TART_BASE_REFRESH_SIPOFF_PACKER_TIMEOUT_SEC=1
  set --
  source "$TMP/refresh-functions.sh"
  run_tart_locked() { printf 'locked %s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"; return 0; }
  create_sipoff_candidate \
    "macos-27.0-26a5421a-sipoff" \
    "macos-27.0-26a5421a-sipon" \
    "27.0" \
    "26A5421a" \
    "old-sipoff"
)
rc=$?
set -e

[ "$rc" -eq 1 ] || { echo "expected SIP-off timeout rc=1, got rc=$rc" >&2; exit 1; }
[ -f "$TMP/root/work/tart-base-refresh.blocker.json" ] || { echo "SIP-off timeout wrote no blocker" >&2; exit 1; }
[ "$(blocker_field class)" = "sipoff-recovery-packer-interrupted" ] \
  || { echo "SIP-off timeout must be retryable, got class=$(blocker_field class)" >&2; exit 1; }
case "$(blocker_field reason)" in
  *"packer_rc=124"*"timeout=1s"*) : ;;
  *) echo "SIP-off timeout reason lost rc/deadline: $(blocker_field reason)" >&2; exit 1 ;;
esac
grep -q '^DEADLINE_EXCEEDED=1$' "$TMP/root/logs/tart-base-refresh.log" \
  || { echo "SIP-off timeout did not preserve bounded-command oracle marker" >&2; exit 1; }
case "$(blocker_field next_action)" in
  *repair*) echo "SIP-off timeout must not route to template repair: $(blocker_field next_action)" >&2; exit 1 ;;
esac

echo "tart base refresh packer timeout tests passed"
