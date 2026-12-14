#!/bin/bash
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# These cases pin the bare-floor and reclaim mechanics. Download-size headroom has its own
# coverage in scripts/test-stage-download-headroom.sh, so zero the size estimate here (the stub
# curl answers no HEAD) to keep the floor arithmetic these cases assert unchanged.
export APPLEWORM_MACOS_IPSW_EST_GB=0 APPLEWORM_IOS_IPSW_EST_GB=0 APPLEWORM_IPADOS_IPSW_EST_GB=0
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/data/intel" "$TMP/work" "$TMP/logs" "$TMP/bin" "$TMP/ipsw-ios"
cp "$ROOT/scripts/variant-stage.sh" "$TMP/scripts/"
cp "$ROOT/scripts/stage-download-headroom-lib.sh" "$TMP/scripts/"
cp "$ROOT/scripts/macos-kernel-stage.sh" "$TMP/scripts/"
cp "$ROOT/scripts/variant-kernel-stage.sh" "$TMP/scripts/"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$TMP/scripts/"
cp "$ROOT/scripts/variant_stage_blocked_marker.py" "$TMP/scripts/"
cat > "$TMP/data/intel/ios_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"23G71","device":"iPhone17,1","ipsw_url":"https://example.invalid/iPhone17,1_26.6_23G71_Restore.ipsw"}]
JSON
cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"25ZZZ","title":"fake macOS target"}]
JSON
cat > "$TMP/bin/ipsw" <<'SH'
#!/bin/sh
exit 42
SH
# The manifest row carries an exact ipsw_url, so the stager downloads that URL. Stub curl so
# the test stays hermetic and never touches the network.
cat > "$TMP/bin/curl" <<'SH'
#!/bin/sh
# The size-probe HEAD is not a downloader launch: fail it (no network) so the stager falls back
# to its estimate, and keep it out of the launch log this test asserts on.
case " $* " in *" -fsIL "*) exit 1 ;; esac
if [ -n "${APPLEWORM_TEST_IPSW_CALLS:-}" ]; then printf 'called\n' >> "$APPLEWORM_TEST_IPSW_CALLS"; fi
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
[ "${APPLEWORM_TEST_CURL_RC:-0}" = 0 ] || exit "${APPLEWORM_TEST_CURL_RC}"
[ -n "$out" ] || exit 1
printf 'bytes %s' "$url" > "$out"
SH
chmod +x "$TMP/bin/ipsw" "$TMP/bin/curl"

# A crashed stager used to leave this empty mkdir lock forever. The next pass
# returned success without touching the downloader, permanently freezing the
# missing build while dashboards kept reporting the lane as merely incomplete.
mkdir -p "$TMP/work/ios-variant-stage.lock"
set +e
PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" APPLEWORM_IOS_STAGE_MIN_FREE_GB=0 APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 APPLEWORM_TEST_CURL_RC=22 \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/failure.out" 2>&1
failure_rc=$?
set -e
if [ "$failure_rc" -eq 0 ]; then
  echo "expected failed downloader to propagate a nonzero stage exit" >&2
  cat "$TMP/failure.out" >&2
  exit 1
fi
grep -q "reclaiming stale ios-variant-stage lock" "$TMP/failure.out"
grep -q "ERROR: ipsw download failed" "$TMP/failure.out"

# Opposite edge: a lock whose recorded owner is alive must remain exclusive.
mkdir -p "$TMP/work/ios-variant-stage.lock"
printf '%s\n' "$$" > "$TMP/work/ios-variant-stage.lock/owner.pid"
: > "$TMP/ipsw.calls"
APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" APPLEWORM_IOS_STAGE_MIN_FREE_GB=0 \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/live-lock.out" 2>&1
grep -q "another ios-variant-stage holds" "$TMP/live-lock.out"
if [ -s "$TMP/ipsw.calls" ]; then
  echo "live variant-stage owner did not retain exclusive lock" >&2
  exit 1
fi
rm "$TMP/work/ios-variant-stage.lock/owner.pid"
rmdir "$TMP/work/ios-variant-stage.lock"

mkdir -p "$TMP/ipsw-ios/26.6"
: > "$TMP/ipsw-ios/26.6/iPhone17,1_26.6_23G71_Restore.ipsw"
PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" APPLEWORM_IOS_STAGE_MIN_FREE_GB=0 \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/success.out" 2>&1
grep -q "already staged" "$TMP/success.out"

# The user-space stager is the last-five producer. A deeper historical manifest must not
# make it download row 6 and consume the disk headroom reserved for the current window.
python3 - "$TMP/data/intel/ios_variant_targets.json" "$TMP/ipsw-ios" <<'PYGEN'
import json, os, sys
manifest, root = sys.argv[1:]
rows = []
for i in range(6):
    version = f"26.{i}"
    build = f"23Z{i}"
    name = f"iPhone17,1_{version}_{build}_Restore.ipsw"
    rows.append({"version": version, "build": build, "device": "iPhone17,1",
                 "ipsw_url": f"https://example.invalid/{name}"})
    if i < 5:
        os.makedirs(os.path.join(root, version), exist_ok=True)
        open(os.path.join(root, version, name), "wb").close()
json.dump(rows, open(manifest, "w"))
PYGEN
: > "$TMP/ipsw.calls"
APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" APPLEWORM_TEST_CURL_RC=22 \
  PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" APPLEWORM_IOS_STAGE_MIN_FREE_GB=0 \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/last-five.out" 2>&1
grep -q '23Z4' "$TMP/last-five.out"
if [ -s "$TMP/ipsw.calls" ] || grep -q '23Z5' "$TMP/last-five.out"; then
  echo "variant stage walked historical row 6 instead of stopping at the current last-five window" >&2
  cat "$TMP/last-five.out" >&2
  exit 1
fi

# A bounded/default pass owns the current coverage window. Typed CVE demand may
# reorder rows inside that window, but it must not pull a historical tail row
# into the bounded pass and leave the current newest pair missing.
python3 - "$TMP/data/intel/macos_variant_targets.json" "$TMP/ipsw-macos" "$TMP/demand.json" <<'PYGEN'
import json, os, sys
manifest, root, demand_path = sys.argv[1:]
rows = []
for i in range(5):
    version = f"27.{i}"
    build = f"26A54{i}0a"
    name = f"UniversalMac_{version}_{build}_Restore.ipsw"
    rows.append({"version": version, "build": build, "ipsw_url": f"https://example.invalid/{name}"})
    os.makedirs(os.path.join(root, version), exist_ok=True)
    open(os.path.join(root, version, name), "wb").close()
version = "26.5.2"
build = "25F84"
name = f"UniversalMac_{version}_{build}_Restore.ipsw"
rows.append({"version": version, "build": build, "ipsw_url": f"https://example.invalid/{name}"})
json.dump(rows, open(manifest, "w"))
json.dump({"missing_builds": [{"version": version, "build": build, "source_kind": "ipsw", "rows": 85, "max_priority": 120}]}, open(demand_path, "w"))
PYGEN
: > "$TMP/ipsw.calls"
set +e
APPLEWORM_VARIANT_DEMAND_JSON="$TMP/demand.json" APPLEWORM_VARIANT_TARGET_LIMIT=5 APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" APPLEWORM_TEST_CURL_RC=22 \
  PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw-macos" APPLEWORM_MACOS_STAGE_MIN_FREE_GB=0 APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
  bash "$TMP/scripts/variant-stage.sh" --platform macos > "$TMP/demand-first.out" 2>&1
demand_first_rc=$?
set -e
if [ "$demand_first_rc" -ne 0 ]; then
  echo "historical demand row below bounded window should not make default staging fail" >&2
  cat "$TMP/demand-first.out" >&2
  exit 1
fi
if grep -q "DOWNLOAD: macos 26.5.2 (25F84)" "$TMP/demand-first.out"; then
  echo "historical demand row crowded out bounded latest-coverage window" >&2
  cat "$TMP/demand-first.out" >&2
  exit 1
fi
if grep -q "called" "$TMP/ipsw.calls"; then
  echo "bounded latest-coverage pass invoked downloader for a historical demand row" >&2
  cat "$TMP/demand-first.out" >&2
  exit 1
fi

cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"25ZZZ","title":"fake macOS target"}]
JSON

cat > "$TMP/data/intel/ios_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"23G71","device":"iPhone17,1","ipsw_url":"https://example.invalid/iPhone17,1_26.6_23G71_Restore.ipsw"}]
JSON

rm "$TMP/ipsw-ios/26.6/iPhone17,1_26.6_23G71_Restore.ipsw"
cat > "$TMP/bin/df" <<'SH'
#!/bin/sh
printf 'Filesystem 1G-blocks Used Available Capacity Mounted on\n'
printf '/dev/test 926 820 %s 89%% /System/Volumes/Data\n' "${APPLEWORM_TEST_FREE_GB:?}"
SH
cat > "$TMP/bin/ipsw" <<'SH'
#!/bin/sh
printf 'called\n' >> "${APPLEWORM_TEST_IPSW_CALLS:?}"
exit 0
SH
chmod +x "$TMP/bin/df" "$TMP/bin/ipsw"

APPLEWORM_TEST_FREE_GB=106 APPLEWORM_MOBILE_STAGE_MIN_FREE_GB=100 APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
  PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/mobile-floor-admit.out" 2>&1
grep -q "DOWNLOAD: ios 26.6 (23G71)" "$TMP/mobile-floor-admit.out"
grep -q "called" "$TMP/ipsw.calls"
# The admitted download really stages the row from its manifest ipsw_url, so drop the artifact
# again; otherwise every later case short-circuits on "already staged" and silently stops
# exercising the guard it is meant to test.
[ -f "$TMP/ipsw-ios/26.6/iPhone17,1_26.6_23G71_Restore.ipsw" ] || {
  echo "expected admitted iOS download to stage the IPSW named by the manifest ipsw_url" >&2
  cat "$TMP/mobile-floor-admit.out" >&2
  exit 1
}
rm -f "$TMP/ipsw-ios/26.6/iPhone17,1_26.6_23G71_Restore.ipsw"

: > "$TMP/ipsw.calls"
rm -f "$TMP/work/variant-stage-blocked-ios.json"
set +e
APPLEWORM_TEST_FREE_GB=99 APPLEWORM_MOBILE_STAGE_MIN_FREE_GB=100 APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
  PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/mobile-floor-reject.out" 2>&1
floor_rc=$?
set -e
grep -q "below disk floor 100GB" "$TMP/mobile-floor-reject.out"
if [ -s "$TMP/ipsw.calls" ]; then
  echo "expected iOS staging below the shared mobile floor to avoid downloader launch" >&2
  exit 1
fi
# A resource floor must never be able to report the pass as successful: variant-autostage.sh
# logs `OK: <platform>-variant-stage` on exit 0, which is how 199 consecutive blocked macOS
# passes looked healthy while the whole variant lane produced nothing for 49 days.
if [ "$floor_rc" -eq 0 ]; then
  echo "expected a disk-floor block to exit nonzero, not report the pass as successful" >&2
  cat "$TMP/mobile-floor-reject.out" >&2
  exit 1
fi
# ...and it must name WHICH builds it refused, as a structured marker the audit can read.
BLOCKED_MARKER="$TMP/work/variant-stage-blocked-ios.json"
[ -s "$BLOCKED_MARKER" ] || {
  echo "expected a typed blocked marker at $BLOCKED_MARKER" >&2
  cat "$TMP/mobile-floor-reject.out" >&2
  exit 1
}
python3 - "$BLOCKED_MARKER" <<'PYCHK'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["platform"] == "ios", doc
assert doc["lane"] == "variant-stage", doc
assert doc["blocked_count"] == 1, doc
assert doc["free_gb"] == 99 and doc["floor_gb"] == 100, doc
assert doc["deficit_gb"] == 1, doc
assert doc["reasons"] == ["disk-floor"], doc
assert doc["blocked_builds"] == [
    {"version": "26.6", "build": "23G71", "reason": "disk-floor"}], doc
PYCHK

# --- GREEN opposite edge: back above the floor the lane stages again AND retracts the marker.
# A block that cannot be retracted is just a permanently red audit, which teaches the loop to
# ignore it.
: > "$TMP/ipsw.calls"
APPLEWORM_TEST_FREE_GB=106 APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" \
  PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/mobile-floor-recover.out" 2>&1
grep -q "DOWNLOAD: ios 26.6 (23G71)" "$TMP/mobile-floor-recover.out"
grep -q "called" "$TMP/ipsw.calls"
if [ -e "$BLOCKED_MARKER" ]; then
  echo "expected a recovered staging pass to retract $BLOCKED_MARKER" >&2
  cat "$TMP/mobile-floor-recover.out" >&2
  exit 1
fi
rm -f "$TMP/ipsw-ios/26.6/iPhone17,1_26.6_23G71_Restore.ipsw"

cat > "$TMP/bin/sysctl" <<'SH'
#!/bin/sh
if [ "$1" = "-n" ] && [ "$2" = "kern.memorystatus_vm_pressure_level" ]; then
  echo 2
  exit 0
fi
exit 1
SH
chmod +x "$TMP/bin/sysctl"
: > "$TMP/ipsw.calls"
set +e
APPLEWORM_TEST_FREE_GB=106 APPLEWORM_TEST_IPSW_CALLS="$TMP/ipsw.calls" APPLEWORM_IPSW_PRESSURE_WAIT_SECS=0 \
  PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_IOS_IPSW_ROOT="$TMP/ipsw-ios" \
  bash "$TMP/scripts/variant-stage.sh" --platform ios > "$TMP/pressure-defer.out" 2>&1
pressure_rc=$?
set -e
grep -q "DEFER: memory pressure before ios 26.6 (23G71) download" "$TMP/pressure-defer.out"
if [ -s "$TMP/ipsw.calls" ]; then
  echo "expected memory-pressure guard to avoid downloader launch" >&2
  exit 1
fi
if [ "$pressure_rc" -eq 0 ]; then
  echo "expected a memory-pressure block to exit nonzero rather than report success" >&2
  exit 1
fi
python3 - "$TMP/work/variant-stage-blocked-ios.json" <<'PYCHK'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["reasons"] == ["memory-pressure"], doc
assert doc["blocked_count"] == 1, doc
PYCHK
rm -f "$TMP/bin/sysctl" "$TMP/work/variant-stage-blocked-ios.json"

chmod 600 "$TMP/scripts/variant-kernel-stage.sh"
APPLEWORM_TEST_FREE_GB=200 PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw-macos" APPLEWORM_MACOS_KERNEL_ROOT="$TMP/variant-kernel" APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB=0 \
  bash "$TMP/scripts/macos-kernel-stage.sh" > "$TMP/macos-kernel-wrapper.out" 2>&1
grep -q "MISSING: macos 26.6 (25ZZZ) no staged IPSW" "$TMP/macos-kernel-wrapper.out"
if grep -qi "permission denied" "$TMP/macos-kernel-wrapper.out"; then
  echo "macOS kernel wrapper attempted to exec non-executable variant-kernel-stage.sh directly" >&2
  cat "$TMP/macos-kernel-wrapper.out" >&2
  exit 1
fi

# The kernelcache lane used to walk a hardcoded rows[:5] slice of the manifest, so every build
# scripts/variant-demand-stage.sh appended for an older CVE fix window was structurally invisible
# to it. Give it a manifest deeper than that slice and require it to reach the last row.
python3 - "$TMP/data/intel/macos_variant_targets.json" <<'PYGEN'
import json, sys
rows = [{"version": "26.%d" % i, "build": "25Y%02d" % i, "title": "row %d" % i} for i in range(7)]
json.dump(rows, open(sys.argv[1], "w"))
PYGEN
APPLEWORM_TEST_FREE_GB=200 PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw-macos" APPLEWORM_MACOS_KERNEL_ROOT="$TMP/variant-kernel" APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB=0 \
  bash "$TMP/scripts/variant-kernel-stage.sh" --platform macos > "$TMP/macos-kernel-depth.out" 2>&1
grep -q "MISSING: macos 26.6 (25Y06) no staged IPSW" "$TMP/macos-kernel-depth.out" || {
  echo "kernelcache lane never reached the 7th manifest row; the hardcoded slice is back" >&2
  cat "$TMP/macos-kernel-depth.out" >&2
  exit 1
}
# Opposite edge: a manifest shorter than the old slice still walks exactly its own rows.
cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"25ZZZ","title":"fake macOS target"}]
JSON
APPLEWORM_TEST_FREE_GB=200 PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw-macos" APPLEWORM_MACOS_KERNEL_ROOT="$TMP/variant-kernel" APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB=0 \
  bash "$TMP/scripts/variant-kernel-stage.sh" --platform macos > "$TMP/macos-kernel-short.out" 2>&1
grep -q "staged=0 missing=1 failed=0 blocked=0" "$TMP/macos-kernel-short.out" || {
  echo "expected the short manifest to produce exactly one missing row" >&2
  cat "$TMP/macos-kernel-short.out" >&2
  exit 1
}

cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[{"version":"26.6","build":"25LOW","title":"fake macOS target"}]
JSON
mkdir -p "$TMP/ipsw-macos/26.6"
: > "$TMP/ipsw-macos/26.6/UniversalMac_26.6_25LOW_Restore.ipsw"
cat > "$TMP/bin/ipsw" <<'SH'
#!/bin/sh
if [ "$1" = "extract" ] && [ "$2" = "--kernel" ]; then
	out=""
	while [ "$#" -gt 0 ]; do
		if [ "$1" = "--output" ]; then
			out="$2"
			shift 2
			continue
		fi
		shift
	done
	mkdir -p "$out"
	: > "$out/kernelcache.release.test"
	exit 0
fi
exit 42
SH
cat > "$TMP/bin/file" <<'SH'
#!/bin/sh
echo "Mach-O 64-bit arm64 executable"
SH
chmod +x "$TMP/bin/ipsw" "$TMP/bin/file"
APPLEWORM_TEST_FREE_GB=49 PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw-macos" APPLEWORM_MACOS_KERNEL_ROOT="$TMP/variant-kernel" APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB=50 \
	bash "$TMP/scripts/variant-kernel-stage.sh" --platform macos > "$TMP/macos-kernel-floor-bypass.out" 2>&1
grep -q "ADMIT: free 49GB below disk floor 50GB before 26.6; extracting existing IPSW to unlock raw-IPSW retention" "$TMP/macos-kernel-floor-bypass.out" || {
	echo "kernelcache stage did not bypass soft disk floor for existing raw IPSW" >&2
	cat "$TMP/macos-kernel-floor-bypass.out" >&2
	exit 1
}
grep -q "staged=1 missing=0 failed=0 blocked=0" "$TMP/macos-kernel-floor-bypass.out" || {
	echo "kernelcache floor-bypass did not stage existing raw IPSW" >&2
	cat "$TMP/macos-kernel-floor-bypass.out" >&2
	exit 1
}

APPLEWORM_TEST_FREE_GB=4 PATH="$TMP/bin:/usr/bin:/bin" HOME="$TMP/home" APPLEWORM_MACOS_IPSW_ROOT="$TMP/ipsw-macos" APPLEWORM_MACOS_KERNEL_ROOT="$TMP/variant-kernel-hard-floor" APPLEWORM_MACOS_KERNEL_STAGE_MIN_FREE_GB=50 APPLEWORM_KERNEL_EXTRACT_MIN_FREE_GB=5 \
	bash "$TMP/scripts/variant-kernel-stage.sh" --platform macos > "$TMP/macos-kernel-hard-floor.out" 2>&1 && {
	echo "expected hard kernel-extract floor to block at critically low disk" >&2
	cat "$TMP/macos-kernel-hard-floor.out" >&2
	exit 1
}
grep -q "hard kernel-extract floor 5GB" "$TMP/macos-kernel-hard-floor.out"

echo "ok: variant stage propagates failures, preserves staged inputs, enforces shared mobile disk/memory floors with a typed retractable blocked marker and a nonzero exit, walks the whole kernel manifest, lets kernel extraction unlock raw-IPSW retention under the soft floor, and macOS kernel wrapper invokes bash"
