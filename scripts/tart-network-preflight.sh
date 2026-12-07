#!/bin/bash
# Repair the host-side network prerequisites used by Tart's default macOS NAT.
#
# The DHCP lease-pool reset threshold is DERIVED from the observed vmnet pool,
# never a calibrated constant. Keep this body byte-identical with
# tartNetworkPreflightShell() in cmd/appleworm-mem/verifyvm.go; the drift is guarded
# by TestTartNetworkPreflightShellMatchesRepoScript.
set -u

if [ "$(uname -s 2>/dev/null || true)" != "Darwin" ]; then
  printf '%s\n' "tart-network-preflight: skipped non-Darwin host"
  exit 0
fi

if [ "${APPLEWORM_TART_NETWORK_PREFLIGHT:-1}" = "0" ]; then
  printf '%s\n' "tart-network-preflight: disabled by APPLEWORM_TART_NETWORK_PREFLIGHT=0"
  exit 0
fi

LAUNCHCTL="${APPLEWORM_TART_NETWORK_PREFLIGHT_LAUNCHCTL:-launchctl}"
PGREP="${APPLEWORM_TART_NETWORK_PREFLIGHT_PGREP:-pgrep}"
PKILL="${APPLEWORM_TART_NETWORK_PREFLIGHT_PKILL:-pkill}"
SUDO="${APPLEWORM_TART_NETWORK_PREFLIGHT_SUDO-sudo -n}"
LEASE_FILE="${APPLEWORM_TART_DHCP_LEASE_FILE:-/var/db/dhcpd_leases}"
FORCE_RESET="${APPLEWORM_TART_DHCP_LEASE_FORCE_RESET:-0}"
sudo_run() { if [ -z "$SUDO" ]; then "$@"; else $SUDO "$@"; fi; }
if command -v "$LAUNCHCTL" >/dev/null 2>&1; then
  sudo_run "$LAUNCHCTL" disable system/homebrew.mxcl.socket_vmnet >/dev/null 2>&1 || true
  sudo_run "$LAUNCHCTL" bootout system /Library/LaunchDaemons/homebrew.mxcl.socket_vmnet.plist >/dev/null 2>&1 || true
  sudo_run "$LAUNCHCTL" enable system/com.apple.bootpd >/dev/null 2>&1 || true
  printf '%s\n' "tart-network-preflight: bootpd enabled; socket_vmnet disabled"
fi
if command -v "$PGREP" >/dev/null 2>&1 && "$PGREP" -fq socket_vmnet >/dev/null 2>&1; then
  sudo_run "$PKILL" -f socket_vmnet >/dev/null 2>&1 || true
  printf '%s\n' "tart-network-preflight: stopped running socket_vmnet"
fi
lease_count=0
pool_subnet=""
if [ -r "$LEASE_FILE" ]; then
  lease_count="$(grep -c 'ip_address=' "$LEASE_FILE" 2>/dev/null || true)"
  pool_subnet="$(grep -o 'ip_address=[0-9][0-9.]*' "$LEASE_FILE" 2>/dev/null | sed -e 's/^ip_address=//' -e 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')"
fi
case "$lease_count" in ''|*[!0-9]*) lease_count=0 ;; esac
# The pool is DERIVED, never a calibrated constant: vmnet shared serves one IPv4
# /24 per host, so usable = 256 minus network, broadcast, and the host gateway.
# Reset at 80% occupancy, well below the point where bootpd stops serving a new
# guest -- a static 240 reported healthy at 212 leases while every guest failed
# with "no IP address found" (runtime-host.example, 27.0/26A5425a, 2026-09-03).
pool_usable=0
pool_desc="unknown"
if [ -n "$pool_subnet" ]; then
  pool_usable=253
  pool_desc="${pool_subnet}.0/24"
fi
if [ "$pool_usable" -gt 0 ]; then
  derived_threshold=$(( pool_usable * 80 / 100 ))
else
  derived_threshold=0
fi
LEASE_THRESHOLD="${APPLEWORM_TART_DHCP_LEASE_RESET_THRESHOLD:-$derived_threshold}"
case "$LEASE_THRESHOLD" in ''|*[!0-9]*) LEASE_THRESHOLD="$derived_threshold" ;; esac
if [ "$LEASE_THRESHOLD" -le 0 ]; then LEASE_THRESHOLD=240; fi
# A reset RELEASES held leases. With zero leases held there is nothing to release,
# so a forced reset cannot change the outcome -- it only writes another empty
# backup and kills bootpd. On runtime-host.example the lease file did not exist at all
# after 02:40 on 2026-09-03, and every later forced reset was a pure no-op that
# still bought verify-vm a second full clone+boot deadline. Emit a structured
# reset= token so callers gate on the applied/skipped fact instead of prose.
if [ "$lease_count" -eq 0 ] && { [ "$FORCE_RESET" = "1" ] || [ "$lease_count" -ge "$LEASE_THRESHOLD" ]; }; then
  printf '%s\n' "tart-network-preflight: DHCP lease reset skipped, pool already empty count=$lease_count threshold=$LEASE_THRESHOLD pool=$pool_desc usable=$pool_usable reset=skipped-empty-pool"
elif [ "$FORCE_RESET" = "1" ] || [ "$lease_count" -ge "$LEASE_THRESHOLD" ]; then
  if [ "$FORCE_RESET" = "1" ]; then reason="forced"; else reason="saturated"; fi
  backup="${LEASE_FILE}.appleworm-backup.$(date +%Y%m%d%H%M%S)"
  sudo_run cp "$LEASE_FILE" "$backup" >/dev/null 2>&1 || true
  sudo_run rm -f "$LEASE_FILE" >/dev/null 2>&1 || true
  sudo_run "$PKILL" bootpd >/dev/null 2>&1 || true
  printf '%s\n' "tart-network-preflight: reset $reason DHCP leases count=$lease_count threshold=$LEASE_THRESHOLD pool=$pool_desc usable=$pool_usable reset=applied backup=$backup"
else
  printf '%s\n' "tart-network-preflight: DHCP leases count=$lease_count threshold=$LEASE_THRESHOLD pool=$pool_desc usable=$pool_usable reset=none"
fi
