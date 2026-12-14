#!/bin/bash
# Retention must not delete a raw IPSW a live process is using (a Packer build runs from it via
# `-var ipsw_path=<path>`), must still delete an unreferenced one, and must fail SAFE when the
# in-use check itself cannot run. Temp dirs and a throwaway `sleep` only.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
holder=""
stop_holder() { [ -z "$holder" ] || { pkill -P "$holder" 2>/dev/null || true; kill "$holder" 2>/dev/null || true; }; holder=""; }
trap 'stop_holder; rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/data/intel" "$TMP/home/ipsw-macos/27.2"
cp "$ROOT/scripts/variant-cache-maintenance.py" "$TMP/scripts/variant-cache-maintenance.py"
cat >"$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[
  {"version":"27.2","build":"26B5101f","title":"x"},
  {"version":"27.2","build":"26B5102f","title":"x"}
]
JSON
for b in 26B5101f 26B5102f; do
  bu="$(printf %s "$b" | tr a-z A-Z)"
  d="$TMP/work/variant-diff/new/${b}__Mac14,5/components/usr/share/sandbox"
  mkdir -p "$d" "$TMP/work/variant-kernel/$bu"
  printf 'cache\n' >"$TMP/work/variant-diff/new/${b}__Mac14,5/dyld_shared_cache_arm64e"
  printf 'subcache\n' >"$TMP/work/variant-diff/new/${b}__Mac14,5/dyld_shared_cache_arm64e.01"
  touch "$TMP/work/variant-diff/new/${b}__Mac14,5/components/.components_extracted.test" \
        "$TMP/work/variant-diff/new/${b}__Mac14,5/components/.app_bundles_extracted.test"
  printf '(version 1)\n' >"$d/t.sb"
  printf 'kernel\n' >"$TMP/work/variant-kernel/$bu/kernelcache.release.macos"
  printf 'raw ipsw\n' >"$TMP/home/ipsw-macos/27.2/UniversalMac_27.2_${b}_Restore.ipsw"
done
busy="$TMP/home/ipsw-macos/27.2/UniversalMac_27.2_26B5101f_Restore.ipsw"
idle="$TMP/home/ipsw-macos/27.2/UniversalMac_27.2_26B5102f_Restore.ipsw"

# A live process whose argv names the IPSW, exactly as `packer build -var ipsw_path=<path>` does.
/bin/bash -c "sleep 120; :" "ipsw_path=$busy" &
holder=$!
sleep 0.5

APPLEWORM_OWNER_HOME="$TMP/home" python3 "$TMP/scripts/variant-cache-maintenance.py" --retain --platforms macos >"$TMP/out" 2>&1 || { cat "$TMP/out" >&2; exit 1; }
[ -f "$busy" ] || { echo "FAIL: in-use IPSW was deleted" >&2; cat "$TMP/out" >&2; exit 1; }
grep -q "^.*RETAIN-IPSW-SKIP: $busy reason=in-use pid=$holder" "$TMP/out" || { echo "FAIL: no typed skip line naming pid $holder" >&2; cat "$TMP/out" >&2; exit 1; }
[ ! -f "$idle" ] || { echo "FAIL: unreferenced IPSW was not deleted (guard must not block normal retention)" >&2; cat "$TMP/out" >&2; exit 1; }

# Fail-safe: when the in-use lookup raises, nothing is deleted.
printf 'raw ipsw\n' >"$idle"
cat >"$TMP/failsafe.py" <<'PY'
import importlib.util, os, pathlib, sys
spec = importlib.util.spec_from_file_location("vcm", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
def boom(path): raise LookupError("lsof missing")
m.IPSW_USER_LOOKUP = boom
m.do_raw_ipsw_retention(["macos"], dry_run=False)
PY
stop_holder
APPLEWORM_OWNER_HOME="$TMP/home" python3 "$TMP/failsafe.py" "$TMP/scripts/variant-cache-maintenance.py" >"$TMP/out2" 2>&1 || { cat "$TMP/out2" >&2; exit 1; }
[ -f "$idle" ] && [ -f "$busy" ] || { echo "FAIL: lookup failure deleted a file (must fail safe)" >&2; cat "$TMP/out2" >&2; exit 1; }
grep -q "RETAIN-IPSW-SKIP: .* reason=in-use-check-failed" "$TMP/out2" || { echo "FAIL: fail-safe skip not logged" >&2; cat "$TMP/out2" >&2; exit 1; }

echo "PASS scripts/test-variant-cache-maintenance-ipsw-in-use.sh"
