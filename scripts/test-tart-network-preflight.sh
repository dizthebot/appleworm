#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat >"$TMP/launchctl" <<'SH'
#!/bin/sh
printf 'launchctl %s\n' "$*" >>"$APPLEWORM_TEST_TART_NETWORK_PREFLIGHT_CALLS"
SH
chmod +x "$TMP/launchctl"

cat >"$TMP/pkill" <<'SH'
#!/bin/sh
printf 'pkill %s\n' "$*" >>"$APPLEWORM_TEST_TART_NETWORK_PREFLIGHT_CALLS"
SH
chmod +x "$TMP/pkill"

cat >"$TMP/pgrep" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$TMP/pgrep"

CALLS="$TMP/calls"

# write_leases <file> <count> -> a vmnet-shaped /24 lease file with <count> ip_address= rows
write_leases() {
  local file="$1" count="$2" i=2
  : >"$file"
  while [ "$i" -lt $((count + 2)) ]; do
    printf '{\n\tname=Guest\n\tip_address=192.168.64.%s\n\thw_address=1,02:00:00:00:00:01\n}\n' "$i" >>"$file"
    i=$((i + 1))
  done
}

run_preflight() {
  local lease="$1"
  shift
  : >"$CALLS"
  env "$@" \
    APPLEWORM_TEST_TART_NETWORK_PREFLIGHT_CALLS="$CALLS" \
    APPLEWORM_TART_NETWORK_PREFLIGHT_LAUNCHCTL="$TMP/launchctl" \
    APPLEWORM_TART_NETWORK_PREFLIGHT_PGREP="$TMP/pgrep" \
    APPLEWORM_TART_NETWORK_PREFLIGHT_PKILL="$TMP/pkill" \
    APPLEWORM_TART_NETWORK_PREFLIGHT_SUDO="" \
    APPLEWORM_TART_DHCP_LEASE_FILE="$lease" \
    bash "$ROOT/scripts/tart-network-preflight.sh"
}

fail() { echo "FAIL: $1" >&2; exit 1; }

# ---------------------------------------------------------------------------
# RED case that motivated the change: 212 leases in a /24 pool.
# The old static threshold of 240 reported "healthy" here while every guest
# failed with "no IP address found". The derived threshold (80% of 253 = 202)
# must reset.
# ---------------------------------------------------------------------------
LEASE="$TMP/dhcpd_leases"
write_leases "$LEASE" 212
out="$(run_preflight "$LEASE")"
grep -q 'bootpd enabled; socket_vmnet disabled' <<<"$out" || fail "missing bootpd/socket_vmnet status: $out"
grep -q 'reset saturated DHCP leases count=212 threshold=202 pool=192.168.64.0/24 usable=253' <<<"$out" \
  || fail "derived threshold did not reset a 212-lease /24 pool: $out"
test ! -e "$LEASE" || fail "lease file was not removed"
ls "$TMP"/dhcpd_leases.appleworm-backup.* >/dev/null || fail "no lease backup written"
grep -q 'pkill bootpd' "$CALLS" || fail "bootpd was not restarted"
grep -q 'launchctl disable system/homebrew.mxcl.socket_vmnet' "$CALLS"
grep -q 'launchctl bootout system /Library/LaunchDaemons/homebrew.mxcl.socket_vmnet.plist' "$CALLS"
grep -q 'launchctl enable system/com.apple.bootpd' "$CALLS"
rm -f "$TMP"/dhcpd_leases.appleworm-backup.*

# ---------------------------------------------------------------------------
# OPPOSITE EDGE: a pool that is genuinely healthy must NOT be reset. Wiping
# leases is destructive to every running guest, so under-triggering is the
# only safe failure mode here.
# ---------------------------------------------------------------------------
write_leases "$LEASE" 12
out="$(run_preflight "$LEASE")"
grep -q 'DHCP leases count=12 threshold=202 pool=192.168.64.0/24 usable=253' <<<"$out" \
  || fail "healthy pool note missing derived pool provenance: $out"
# Assert the STRUCTURED token, not the bare word: the healthy line now reports
# reset=none and a substring match would false-fire on it.
grep -q 'reset=applied' <<<"$out" && fail "healthy 12-lease pool was reset: $out"
grep -q 'reset=none' <<<"$out" || fail "healthy pool did not report reset=none: $out"
test -e "$LEASE" || fail "healthy lease file was destroyed"

# ---------------------------------------------------------------------------
# Explicit operator override still wins over the derived threshold.
# ---------------------------------------------------------------------------
out="$(run_preflight "$LEASE" APPLEWORM_TART_DHCP_LEASE_RESET_THRESHOLD=2)"
grep -q 'reset saturated DHCP leases count=12 threshold=2' <<<"$out" \
  || fail "explicit APPLEWORM_TART_DHCP_LEASE_RESET_THRESHOLD override ignored: $out"
test ! -e "$LEASE" || fail "override reset did not remove the lease file"
rm -f "$TMP"/dhcpd_leases.appleworm-backup.*

# ---------------------------------------------------------------------------
# Forced reset: verify-vm's one-shot recovery after "no IP address found" must
# reset regardless of occupancy, and must say it was forced (not saturated) so
# the reason survives into the run record.
# ---------------------------------------------------------------------------
write_leases "$LEASE" 3
out="$(run_preflight "$LEASE" APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1)"
grep -q 'reset forced DHCP leases count=3 threshold=202' <<<"$out" \
  || fail "forced reset did not fire or did not name its reason: $out"
test ! -e "$LEASE" || fail "forced reset did not remove the lease file"
rm -f "$TMP"/dhcpd_leases.appleworm-backup.*

# ---------------------------------------------------------------------------
# Must-still-fail guard: force=0 on a healthy pool stays a no-op.
# ---------------------------------------------------------------------------
write_leases "$LEASE" 3
out="$(run_preflight "$LEASE" APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=0)"
grep -q 'reset=applied' <<<"$out" && fail "FORCE_RESET=0 still reset the pool: $out"
grep -q 'reset=none' <<<"$out" || fail "FORCE_RESET=0 did not report reset=none: $out"
test -e "$LEASE" || fail "FORCE_RESET=0 destroyed the lease file"

# ---------------------------------------------------------------------------
# Empty pool: a reset RELEASES held leases, so with zero leases held a forced
# reset cannot help. On runtime-host.example /var/db/dhcpd_leases did not exist after
# 02:40 on 2026-09-03 and every later forced reset wrote an empty backup, killed
# bootpd, and still bought verify-vm a second full clone+boot deadline.
# ---------------------------------------------------------------------------
rm -f "$LEASE" "$TMP"/dhcpd_leases.appleworm-backup.*
out="$(run_preflight "$LEASE" APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1)"
grep -q 'reset=skipped-empty-pool' <<<"$out" \
  || fail "forced reset on an empty pool was not skipped: $out"
grep -q 'reset=applied' <<<"$out" && fail "empty-pool skip reported itself as applied: $out"
ls "$TMP"/dhcpd_leases.appleworm-backup.* >/dev/null 2>&1 \
  && fail "empty-pool skip still wrote a backup: $out"

# OPPOSITE EDGE (must still fire): a populated pool under FORCE_RESET is reset.
write_leases "$LEASE" 3
out="$(run_preflight "$LEASE" APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1)"
grep -q 'reset=applied' <<<"$out" || fail "forced reset on a populated pool regressed: $out"
test ! -e "$LEASE" || fail "populated pool was not actually reset: $out"
rm -f "$TMP"/dhcpd_leases.appleworm-backup.*

echo "ok: scripts/test-tart-network-preflight.sh"
