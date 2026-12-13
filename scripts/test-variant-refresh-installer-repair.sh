#!/bin/bash
# A cache-kind macOS build with no raw IPSW must repair its standalone components through the Go stager's
# components-only mode (build's own full installer), handing it variant-refresh's carrier-shape selector.
set -euo pipefail

REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/logs" "$TMP/out/components"

fn="$(awk '/^repair_components_from_installer\(\) \{/,/^\}/' "$REPO/scripts/variant-refresh.sh")"
[ -n "$fn" ] || { echo "FAIL: repair_components_from_installer not found in scripts/variant-refresh.sh" >&2; exit 1; }

cat > "$TMP/bin/appleworm-mem" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >> "$APPLEWORM_TEST_MEM_CALLS"
[ "${APPLEWORM_TEST_MEM_RC:-0}" = "0" ]
SH
chmod +x "$TMP/bin/appleworm-mem"

export APPLEWORM_TEST_MEM_CALLS="$TMP/calls.log"
ROOT="$TMP"
PLATFORM=macos
MEM="$TMP/bin/appleworm-mem"
MIN_FREE_DISK_GB=50
log() { printf '%s\n' "$*" >> "$TMP/log.txt"; }
eval "$fn"

PATTERN='^(/usr/sbin/[^/]+)$'
repair_components_from_installer 25G83 "$TMP/out/components" "$PATTERN" COMPONENT
grep -q -- "variant-full-installer-stage --platform macos --repair-components 25G83 --extract-pattern ^(/usr/sbin/\[^/\]+)\$ --components-dir $TMP/out/components --min-free-gb 50" "$TMP/calls.log" || {
  echo "FAIL: stager not invoked with the repair arguments:" >&2; cat "$TMP/calls.log" >&2; exit 1; }
grep -q 'COMPONENT_INSTALLER_REPAIR_DONE: 25G83' "$TMP/log.txt" || { echo "FAIL: missing DONE log" >&2; exit 1; }

if APPLEWORM_TEST_MEM_RC=1 repair_components_from_installer 25G83 "$TMP/out/components" "$PATTERN" COMPONENT; then
  echo "FAIL: a failed stager run must fail the repair" >&2; exit 1
fi
PLATFORM=ios
if repair_components_from_installer 25G83 "$TMP/out/components" "$PATTERN" COMPONENT; then
  echo "FAIL: installer repair is macOS-only" >&2; exit 1
fi

# Both extraction paths must route their no-IPSW case through the shared helper with their own selector.
grep -q 'repair_components_from_installer "\$build" "\$out_dir" "\$COMPONENT_EXTRACT_PATTERN" "COMPONENT"' "$REPO/scripts/variant-refresh.sh" || { echo "FAIL: component path does not use the installer repair" >&2; exit 1; }
grep -q 'repair_components_from_installer "\$build" "\$out_dir" "\$APP_BUNDLE_EXTRACT_PATTERN" "APP_BUNDLE"' "$REPO/scripts/variant-refresh.sh" || { echo "FAIL: app-bundle path does not use the installer repair" >&2; exit 1; }
echo "variant-refresh installer repair test PASSED"
