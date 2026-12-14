#!/bin/bash
# Paired adversarial coverage for restore-IPSW download headroom.
#
# Failure this reproduces: variant-stage.sh and tart-restore-stage.sh checked free disk against
# the floor but ignored the size of the file about to be downloaded. Two ~26GB macOS restore
# IPSWs started at ~80GB free, each passing the 50GB floor, and free then fell to ~31GB, below
# the floor, starving the hunter's VM runs. The sibling full-installer path already reserves
# floor + package scratch. Restore-IPSW staging must reserve the download size the same way,
# from the URL's Content-Length, with an env-overridable per-platform estimate only as fallback.
# One shared helper (scripts/stage-download-headroom-lib.sh) serves both stagers.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PASS=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { PASS=$((PASS + 1)); echo "ok - $*"; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

GIB=1073741824
LIB="$ROOT/scripts/stage-download-headroom-lib.sh"

# Shared PATH shims. df reports $TEST_FREE_GB as the Avail column; curl answers HEAD requests
# from $TEST_HEAD_BYTES (or fails when TEST_HEAD_FAIL=1) and records every call.
make_stubs() {
  local dir="$1"
  mkdir -p "$dir/stubs"
  cat >"$dir/stubs/df" <<STUB
#!/bin/bash
echo "Filesystem 1G-blocks Used Avail Capacity Mounted on"
echo "/dev/disk0s1 1000 900 \${TEST_FREE_GB:-0} 90% /System/Volumes/Data"
STUB
  cat >"$dir/stubs/curl" <<STUB
#!/bin/bash
head=0; out=""; url=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -*I*) head=1; shift ;;
    http*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
if [ "\$head" = 1 ]; then
  printf '%s\n' "\$url" >>"$dir/head.calls"
  [ "\${TEST_HEAD_FAIL:-0}" != 1 ] || exit 22
  # A redirect hop first (small body), then the real object: the LAST content-length wins.
  printf 'HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: %s\r\n\r\n' "\$url"
  printf 'HTTP/2 200\r\nContent-Length: %s\r\n\r\n' "\${TEST_HEAD_BYTES:-0}"
  exit 0
fi
printf '%s\n' "\$url" >>"$dir/dl.calls"
[ -n "\$out" ] || exit 1
printf 'bytes' >"\$out"
STUB
  cat >"$dir/stubs/sw_vers" <<STUB
#!/bin/bash
case "\${1:-}" in
  -productVersion) echo "27.9" ;;
  -buildVersion) echo "99Z0000z" ;;
esac
STUB
  chmod +x "$dir/stubs/df" "$dir/stubs/curl" "$dir/stubs/sw_vers"
}

# --- Unit: the shared helper -------------------------------------------------------------
[ -f "$LIB" ] || fail "missing shared helper $LIB"
U="$TMP/unit"; make_stubs "$U"
unit() { # unit <env assignments...> -- <command...>; runs with shims on PATH, lib sourced
  (
    export PATH="$U/stubs:$PATH"
    while [ "$1" != "--" ]; do export "$1"; shift; done
    shift
    . "$LIB"
    "$@"
  )
}
U_URL="https://updates.cdn-apple.com/x/UniversalMac_27.9_99A1111a_Restore.ipsw"

got="$(unit TEST_HEAD_BYTES=$((26 * GIB - 5)) -- stage_download_expected "$U_URL" macos)"
[ "$got" = "26 content-length" ] || fail "content-length just under 26GiB must read as 26GB, got '$got'"
got="$(unit TEST_HEAD_BYTES=$((26 * GIB + 1)) -- stage_download_expected "$U_URL" macos)"
[ "$got" = "27 content-length" ] || fail "content-length just over 26GiB must round UP to 27GB, got '$got'"
ok "expected size is the LAST content-length, rounded up to GB"

got="$(unit TEST_HEAD_FAIL=1 -- stage_download_expected "$U_URL" macos)"
[ "$got" = "30 estimate" ] || fail "macos HEAD failure must fall back to the 30GB default, got '$got'"
got="$(unit TEST_HEAD_FAIL=1 APPLEWORM_MACOS_IPSW_EST_GB=41 -- stage_download_expected "$U_URL" macos)"
[ "$got" = "41 estimate" ] || fail "macos estimate must honour APPLEWORM_MACOS_IPSW_EST_GB, got '$got'"
got="$(unit TEST_HEAD_FAIL=1 -- stage_download_expected "$U_URL" ios)"
[ "$got" = "12 estimate" ] || fail "ios fallback default is 12GB, got '$got'"
got="$(unit TEST_HEAD_FAIL=1 APPLEWORM_IPADOS_IPSW_EST_GB=15 -- stage_download_expected "$U_URL" ipados)"
[ "$got" = "15 estimate" ] || fail "ipados estimate must honour APPLEWORM_IPADOS_IPSW_EST_GB, got '$got'"
got="$(unit TEST_HEAD_BYTES=0 -- stage_download_expected "$U_URL" macos)"
[ "$got" = "30 estimate" ] || fail "a zero/absent content-length must not be trusted, got '$got'"
got="$(unit TEST_HEAD_FAIL=1 -- stage_download_expected "" macos)"
[ "$got" = "30 estimate" ] || fail "an empty URL must use the estimate without any request, got '$got'"
ok "HEAD failure / zero length / empty URL fall back to the env-overridable per-platform estimate"

P="$TMP/partial.bin"; head -c 1048576 /dev/zero >"$P"
got="$(unit TEST_HEAD_BYTES=$((26 * GIB)) -- stage_download_expected "$U_URL" macos "$P")"
[ "$got" = "26 content-length" ] || fail "a 1MiB partial must not change a 26GiB remainder past rounding, got '$got'"
big="$TMP/partial-big.bin"; : >"$big"; dd if=/dev/zero of="$big" bs=1048576 seek=3071 count=1 2>/dev/null   # 3GiB sparse
got="$(unit TEST_HEAD_BYTES=$((26 * GIB)) -- stage_download_expected "$U_URL" macos "$big")"
[ "$got" = "23 content-length" ] || fail "a 3GiB in-flight partial must reduce the remaining reservation to 23GB, got '$got'"
ok "bytes already on disk in the .partial are not reserved twice"

unit -- stage_download_headroom_ok 102 26 50 || fail "free 102 covers floor 50 + 26 + 26 scratch exactly"
if unit -- stage_download_headroom_ok 101 26 50; then fail "free 101 must not cover floor 50 + 2x26"; fi
if unit -- stage_download_headroom_ok 80 26 50; then fail "free 80 must not cover floor 50 + 2x26 (the incident)"; fi
unit -- stage_download_headroom_ok 120 26 50 || fail "free 120 covers floor 50 + 2x26"
got="$(unit -- stage_download_required_gb 26 50)"
[ "$got" = "102" ] || fail "required = floor + download + equal scratch (sibling full-installer rule), got '$got'"
ok "headroom decision: free >= floor + 2x expected (download + extraction scratch)"

# --- Integration: variant-stage.sh -------------------------------------------------------
IPSW_URL="https://updates.cdn-apple.com/2026SummerSeed/abc/UniversalMac_27.9_99A1111a_Restore.ipsw"
IPSW_FILE="UniversalMac_27.9_99A1111a_Restore.ipsw"
OTHER_URL="https://updates.cdn-apple.com/2026SummerSeed/def/UniversalMac_27.9_99A2222b_Restore.ipsw"

vs_case() {
  local dir="$1" manifest="$2"
  mkdir -p "$dir/scripts" "$dir/data/intel" "$dir/work" "$dir/logs" "$dir/home" "$dir/dest"
  cp "$ROOT/scripts/variant-stage.sh" "$ROOT/scripts/dyld-cache-lib.sh" "$ROOT/scripts/variant_stage_blocked_marker.py" "$dir/scripts/"
  [ ! -f "$LIB" ] || cp "$LIB" "$dir/scripts/"
  printf '%s\n' "$manifest" >"$dir/data/intel/macos_variant_targets.json"
  make_stubs "$dir"
}
vs_run() { # vs_run <dir> <free_gb> [extra env...]
  local dir="$1" free="$2"; shift 2
  set +e
  env PATH="$dir/stubs:$PATH" HOME="$dir/home" APPLEWORM_MACOS_IPSW_ROOT="$dir/dest" \
    APPLEWORM_MACOS_STAGE_MIN_FREE_GB=50 APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
    TEST_FREE_GB="$free" "$@" \
    bash "$dir/scripts/variant-stage.sh" --platform macos >"$dir/stdout" 2>&1
  VS_RC=$?
  set -e
}

# Case 1 (the incident): free 80, 26GB image, floor 50 -> defer, typed disk-floor, no bytes.
C1="$TMP/vs-defer"; vs_case "$C1" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
vs_run "$C1" 80 TEST_HEAD_BYTES=$((26 * GIB))
[ ! -f "$C1/dl.calls" ] || fail "case1 started a download at 80GB free with a 26GB image and a 50GB floor: $(cat "$C1/stdout")"
[ "$VS_RC" != 0 ] || fail "case1 must exit nonzero (blocked), got 0: $(cat "$C1/stdout")"
grep -q "DEFER: free 80GB - expected 26GB (+26GB extraction scratch) below disk floor 50GB before 27.9 (99A1111a) (need 102GB)" "$C1/stdout" || fail "case1 DEFER line wrong: $(cat "$C1/stdout")"
grep -q '99A1111a' "$C1/work/variant-stage-blocked-macos.json" && grep -q 'disk-floor' "$C1/work/variant-stage-blocked-macos.json" || fail "case1 did not write the typed disk-floor marker"
[ ! -e "$C1/dest/27.9/$IPSW_FILE.partial" ] && [ ! -e "$C1/dest/27.9/$IPSW_FILE" ] || fail "case1 left bytes on disk"
ok "variant-stage: 80GB free + 26GB image + 50GB floor (need 102GB) defers with typed disk-floor and no download"

# Case 2: free 120 -> proceeds.
C2="$TMP/vs-proceed"; vs_case "$C2" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
vs_run "$C2" 120 TEST_HEAD_BYTES=$((26 * GIB))
[ "$VS_RC" = 0 ] || fail "case2 expected exit 0, got $VS_RC: $(cat "$C2/stdout")"
grep -qx "$IPSW_URL" "$C2/dl.calls" || fail "case2 did not download at 120GB free: $(cat "$C2/stdout")"
[ -f "$C2/dest/27.9/$IPSW_FILE" ] || fail "case2 did not stage the IPSW"
ok "variant-stage: 120GB free + 26GB image proceeds and stages"

# Case 3: HEAD fails -> env estimate (30) decides; 75 defers, 85 proceeds, override honoured.
C3="$TMP/vs-estimate-defer"; vs_case "$C3" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
vs_run "$C3" 105 TEST_HEAD_FAIL=1
[ ! -f "$C3/dl.calls" ] || fail "case3 downloaded although the 30GB estimate leaves 45GB < 50GB floor"
grep -q "DEFER: free 105GB - expected 30GB (+30GB extraction scratch) below disk floor 50GB before 27.9 (99A1111a) (need 110GB)" "$C3/stdout" || fail "case3 DEFER line wrong: $(cat "$C3/stdout")"
C3b="$TMP/vs-estimate-proceed"; vs_case "$C3b" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
vs_run "$C3b" 115 TEST_HEAD_FAIL=1
[ -f "$C3b/dl.calls" ] || fail "case3b did not download at 115GB free with a 30GB estimate: $(cat "$C3b/stdout")"
C3c="$TMP/vs-estimate-override"; vs_case "$C3c" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
vs_run "$C3c" 115 TEST_HEAD_FAIL=1 APPLEWORM_MACOS_IPSW_EST_GB=40
[ ! -f "$C3c/dl.calls" ] || fail "case3c ignored APPLEWORM_MACOS_IPSW_EST_GB=40"
ok "variant-stage: HEAD failure uses the env-overridable estimate"

# Case 4: already-staged row at 40GB free (< floor) is never blocked and never re-fetched.
C4="$TMP/vs-staged"; vs_case "$C4" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
mkdir -p "$C4/dest/27.9"; printf 'staged' >"$C4/dest/27.9/$IPSW_FILE"
vs_run "$C4" 40 TEST_HEAD_BYTES=$((26 * GIB))
[ "$VS_RC" = 0 ] || fail "case4 already-staged row must not fail the pass, rc=$VS_RC: $(cat "$C4/stdout")"
grep -q "already staged" "$C4/stdout" || fail "case4 lost the already-staged reconcile: $(cat "$C4/stdout")"
[ ! -f "$C4/dl.calls" ] && [ ! -f "$C4/head.calls" ] || fail "case4 made network requests for an already-staged row"
[ ! -e "$C4/work/variant-stage-blocked-macos.json" ] || fail "case4 wrote a blocked marker for a staged row"
ok "variant-stage: already-staged row at 40GB free is not blocked and makes no request"

# Case 5: the walk continues past a deferred row so a later staged row still reconciles.
C5="$TMP/vs-walk"; vs_case "$C5" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"},{\"version\":\"27.9\",\"build\":\"99A2222b\",\"ipsw_url\":\"$OTHER_URL\"}]"
mkdir -p "$C5/dest/27.9"; printf 'staged' >"$C5/dest/27.9/UniversalMac_27.9_99A2222b_Restore.ipsw"
vs_run "$C5" 80 TEST_HEAD_BYTES=$((26 * GIB))
grep -q "DEFER: free 80GB - expected 26GB" "$C5/stdout" || fail "case5 missing defer for first row: $(cat "$C5/stdout")"
grep -q "99A2222b) already staged" "$C5/stdout" || fail "case5 walk stopped at the deferred row: $(cat "$C5/stdout")"
ok "variant-stage: deferred row does not stop the manifest walk"

# Case 6: floor 0 (gate disabled) makes no HEAD request.
C6="$TMP/vs-floor0"; vs_case "$C6" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$IPSW_URL\"}]"
vs_run "$C6" 0 APPLEWORM_MACOS_STAGE_MIN_FREE_GB=0 TEST_HEAD_BYTES=$((26 * GIB))
[ ! -f "$C6/head.calls" ] || fail "case6 sent a HEAD request with the floor disabled"
[ -f "$C6/dl.calls" ] || fail "case6 did not download with the floor disabled"
ok "variant-stage: floor 0 disables the gate and sends no HEAD"

# --- Integration: tart-restore-stage.sh --------------------------------------------------
tr_case() {
  local dir="$1"
  mkdir -p "$dir/scripts" "$dir/data/intel" "$dir/work" "$dir/logs" "$dir/home" "$dir/dest"
  cp "$ROOT/scripts/tart-restore-stage.sh" "$dir/scripts/"
  [ ! -f "$LIB" ] || cp "$LIB" "$dir/scripts/"
  printf '[{"version":"27.9","build":"99Z0000z","ipsw_url":"%s"}]\n' \
    "https://updates.cdn-apple.com/s/UniversalMac_27.9_99Z0000z_Restore.ipsw" >"$dir/data/intel/macos_variant_targets.json"
  make_stubs "$dir"
}
tr_run() {
  local dir="$1" free="$2"; shift 2
  set +e
  env PATH="$dir/stubs:$PATH" HOME="$dir/home" APPLEWORM_MACOS_IPSW_ROOT="$dir/dest" \
    APPLEWORM_TART_RESTORE_STAGE_MIN_FREE_GB=50 TEST_FREE_GB="$free" "$@" \
    bash "$dir/scripts/tart-restore-stage.sh" --force >"$dir/stdout" 2>&1
  TR_RC=$?
  set -e
}
T1="$TMP/tart-defer"; tr_case "$T1"
tr_run "$T1" 80 TEST_HEAD_BYTES=$((26 * GIB))
[ ! -f "$T1/dl.calls" ] || fail "tart started a download at 80GB free with a 26GB image: $(cat "$T1/stdout")"
grep -q "DEFER: free 80GB - expected 26GB (+26GB extraction scratch) below disk floor 50GB before staging UniversalMac_27.9_99Z0000z_Restore.ipsw (need 102GB)" "$T1/stdout" || fail "tart DEFER line wrong: $(cat "$T1/stdout")"
T2="$TMP/tart-proceed"; tr_case "$T2"
tr_run "$T2" 120 TEST_HEAD_BYTES=$((26 * GIB))
grep -q "^https://updates.cdn-apple.com/s/UniversalMac_27.9_99Z0000z_Restore.ipsw$" "$T2/dl.calls" || fail "tart did not download at 120GB free: $(cat "$T2/stdout")"
T3="$TMP/tart-estimate"; tr_case "$T3"
tr_run "$T3" 105 TEST_HEAD_FAIL=1
[ ! -f "$T3/dl.calls" ] || fail "tart downloaded although the 30GB estimate needs 110GB and only 105GB are free"
T4="$TMP/tart-resume"; tr_case "$T4"; mkdir -p "$T4/dest/27.9"; printf 'p' >"$T4/dest/27.9/UniversalMac_27.9_99Z0000z_Restore.ipsw.partial"
tr_run "$T4" 40 TEST_HEAD_BYTES=$((26 * GIB))
grep -q "RESUME:" "$T4/stdout" && [ -f "$T4/dl.calls" ] || fail "tart in-flight partial must still resume below the floor: $(cat "$T4/stdout")"
ok "tart-restore-stage: same headroom rule via the shared helper; in-flight partial still resumes"

# Single source of truth: neither stager carries its own Content-Length parser.
if grep -l -i 'content-length' "$ROOT/scripts/variant-stage.sh" "$ROOT/scripts/tart-restore-stage.sh" 2>/dev/null | grep -q .; then
  fail "a stager re-implements the Content-Length probe instead of using the shared helper"
fi
grep -q 'stage-download-headroom-lib.sh' "$ROOT/scripts/variant-stage.sh" || fail "variant-stage.sh does not source the shared helper"
grep -q 'stage-download-headroom-lib.sh' "$ROOT/scripts/tart-restore-stage.sh" || fail "tart-restore-stage.sh does not source the shared helper"
ok "both stagers source the one shared helper"

echo "PASS ${PASS}/${PASS} scripts/test-stage-download-headroom.sh"
