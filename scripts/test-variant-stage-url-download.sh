#!/bin/bash
# Paired adversarial coverage for exact-build staging in scripts/variant-stage.sh.
#
# Failure this reproduces: every row of data/intel/*_variant_targets.json carries the exact
# CDN ipsw_url for its build, but the stage loop parsed that URL and then discarded it,
# downloading through `ipsw download ipsw --version` instead. The ipsw.me version API 404s on
# every seed build, and a version string cannot select between the several manifest rows that
# share it, so no seed build could ever stage and a point-release row could stage the wrong
# bytes. A single failing row also aborted the whole pass, discarding the builds behind it.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PASS=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { PASS=$((PASS + 1)); echo "ok - $*"; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Build an isolated ROOT so the stager never touches the live repo manifest/logs/work dirs.
make_case() {
  local dir="$1" manifest_json="$2"
  mkdir -p "$dir/scripts" "$dir/data/intel" "$dir/work" "$dir/logs" "$dir/stubs" "$dir/home" "$dir/dest"
  cp "$ROOT/scripts/variant-stage.sh" "$dir/scripts/variant-stage.sh"
  cp "$ROOT/scripts/stage-download-headroom-lib.sh" "$dir/scripts/"
  cp "$ROOT/scripts/dyld-cache-lib.sh" "$dir/scripts/dyld-cache-lib.sh"
  printf '%s\n' "$manifest_json" >"$dir/data/intel/macos_variant_targets.json"

  cat >"$dir/stubs/ipsw" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >>"$dir/ipsw.calls"
exit \${APPLEWORM_TEST_IPSW_RC:-0}
STUB

  # The curl stub records the exact URL and output path so a case can assert which build's
  # bytes were requested, and can be told to fail for one specific URL.
  cat >"$dir/stubs/curl" <<STUB
#!/bin/bash
out=""
url=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    http*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "\$url" >>"$dir/curl.calls"
if [ -n "\${APPLEWORM_TEST_CURL_FAIL_URL:-}" ] && [ "\$url" = "\${APPLEWORM_TEST_CURL_FAIL_URL}" ]; then
  exit 22
fi
[ -n "\$out" ] || exit 1
printf 'ipsw-bytes-for %s' "\$url" >"\$out"
# Simulates a reaper unlinking the in-flight .partial: curl still exits 0.
if [ "\${APPLEWORM_TEST_CURL_VANISH:-0}" = 1 ]; then rm -f "\$out"; fi
STUB
  # sw_vers is stubbed so the live-host-build short circuit can never fire: without this the
  # case outcome would depend on which build the audit host happens to run.
  cat >"$dir/stubs/sw_vers" <<STUB
#!/bin/bash
case "\${1:-}" in
  -productVersion) echo "27.9" ;;
  -buildVersion) echo "99Z0000z" ;;
esac
STUB
  chmod +x "$dir/stubs/ipsw" "$dir/stubs/curl" "$dir/stubs/sw_vers"
}

run_case() {
  local dir="$1"
  set +e
  PATH="$dir/stubs:$PATH" HOME="$dir/home" \
    APPLEWORM_MACOS_IPSW_ROOT="$dir/dest" \
    APPLEWORM_MACOS_STAGE_MIN_FREE_GB=0 \
    APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
    APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
    bash "$dir/scripts/variant-stage.sh" --platform macos >"$dir/stdout" 2>&1
  local rc=$?
  set -e
  echo "$rc"
}

SEED_URL="https://updates.cdn-apple.com/2026SummerSeed/abc/UniversalMac_27.9_99A1111a_Restore.ipsw"
SEED_FILE="UniversalMac_27.9_99A1111a_Restore.ipsw"
OLD_URL="https://updates.cdn-apple.com/2026SummerSeed/def/UniversalMac_27.9_99A2222b_Restore.ipsw"
OLD_FILE="UniversalMac_27.9_99A2222b_Restore.ipsw"

# --- Case 1 (RED before the fix): a seed row is staged from its own CDN URL, not ipsw.me.
C1="$TMP/exact-url"
make_case "$C1" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$SEED_URL\"}]"
rc="$(run_case "$C1")"
[ "$rc" = 0 ] || fail "case1 expected exit 0, got $rc: $(cat "$C1/stdout")"
grep -qx "$SEED_URL" "$C1/curl.calls" || fail "case1 did not download the row's exact CDN URL: $(cat "$C1/stdout")"
[ ! -f "$C1/ipsw.calls" ] || fail "case1 fell back to the ipsw.me version API despite having a URL"
[ -f "$C1/dest/27.9/$SEED_FILE" ] || fail "case1 did not stage $SEED_FILE"
[ ! -f "$C1/dest/27.9/$SEED_FILE.partial" ] || fail "case1 left a .partial behind"
ok "seed build stages from the manifest ipsw_url and never queries the version API"

# --- Case 2 (opposite edge): a row with no ipsw_url still uses the ipsw downloader.
C2="$TMP/no-url"
make_case "$C2" '[{"version":"26.6.1","build":"25G76","ipsw_url":""}]'
rc="$(run_case "$C2")"
[ "$rc" = 0 ] || fail "case2 expected exit 0, got $rc: $(cat "$C2/stdout")"
[ -f "$C2/ipsw.calls" ] || fail "case2 lost the ipsw downloader fallback for URL-less rows"
grep -q -- "--version 26.6.1" "$C2/ipsw.calls" || fail "case2 fallback did not request the row version: $(cat "$C2/ipsw.calls")"
[ ! -f "$C2/curl.calls" ] || fail "case2 tried to curl a row that has no URL"
ok "URL-less row still falls back to the ipsw downloader"

# --- Case 3 (must still fail): a failed download is reported and never promotes bytes, but
# the builds behind it in the manifest still stage.
C3="$TMP/partial-success"
make_case "$C3" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$SEED_URL\"},{\"version\":\"27.9\",\"build\":\"99A2222b\",\"ipsw_url\":\"$OLD_URL\"}]"
set +e
PATH="$C3/stubs:$PATH" HOME="$C3/home" APPLEWORM_MACOS_IPSW_ROOT="$C3/dest" \
  APPLEWORM_MACOS_STAGE_MIN_FREE_GB=0 APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
  APPLEWORM_TEST_CURL_FAIL_URL="$SEED_URL" \
  bash "$C3/scripts/variant-stage.sh" --platform macos >"$C3/stdout" 2>&1
rc=$?
set -e
[ "$rc" != 0 ] || fail "case3 must still propagate a nonzero exit when a build fails"
grep -q "ERROR: ipsw download failed for macos 27.9 (99A1111a)" "$C3/stdout" || fail "case3 lost the failure log: $(cat "$C3/stdout")"
[ ! -f "$C3/dest/27.9/$SEED_FILE" ] || fail "case3 promoted bytes for a failed download"
[ -f "$C3/dest/27.9/$OLD_FILE" ] || fail "case3 discarded the build behind the failing row: $(cat "$C3/stdout")"
grep -q "staging pass complete with 1 failed build(s)" "$C3/stdout" || fail "case3 did not report the failure count: $(cat "$C3/stdout")"
ok "one unavailable build is reported nonzero yet the remaining builds still stage"

# --- Case 4 (must still fail): a manifest URL whose basename names another build is refused
# before any download, so no build's directory can receive another build's bytes.
C4="$TMP/build-mismatch"
make_case "$C4" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$OLD_URL\"}]"
rc="$(run_case "$C4")"
[ "$rc" != 0 ] || fail "case4 expected a nonzero exit for a mismatched manifest URL"
grep -q "does not name build 99A1111a" "$C4/stdout" || fail "case4 lost the build-mismatch guard: $(cat "$C4/stdout")"
[ ! -f "$C4/curl.calls" ] || fail "case4 downloaded a URL that names a different build"
[ ! -f "$C4/ipsw.calls" ] || fail "case4 silently fell back to the version API on a bad row"
ok "manifest URL that names another build is refused before any download"

# --- Case 5 (neighboring valid behavior): an already-staged build short-circuits, no network.
C5="$TMP/already"
make_case "$C5" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$SEED_URL\"}]"
mkdir -p "$C5/dest/27.9"
printf 'staged' >"$C5/dest/27.9/$SEED_FILE"
rc="$(run_case "$C5")"
[ "$rc" = 0 ] || fail "case5 expected exit 0, got $rc: $(cat "$C5/stdout")"
grep -q "already staged" "$C5/stdout" || fail "case5 lost the already-staged short circuit: $(cat "$C5/stdout")"
[ ! -f "$C5/curl.calls" ] || fail "case5 re-downloaded an already-staged build"
ok "already-staged build still short-circuits without any download"

# A catalog-served InstallAssistant row has no restore IPSW. The restore-IPSW
# stager must leave it to the dedicated full-installer materializer.
C6="$TMP/full-installer"
make_case "$C6" '[{"version":"27.9","build":"99A3333c","source_type":"full-installer","installassistant_version":"27.9","ipsw_url":""}]'
rc="$(run_case "$C6")"
[ "$rc" = 0 ] || fail "case6 expected restore-IPSW stager to leave full-installer ownership to dedicated producer"
grep -q "SKIP_FULL_INSTALLER: macos 27.9 (99A3333c)" "$C6/stdout" || fail "case6 lost typed source routing: $(cat "$C6/stdout")"
[ ! -f "$C6/ipsw.calls" ] || fail "case6 routed a full-installer row to the restore-IPSW API"
[ ! -f "$C6/curl.calls" ] || fail "case6 routed a full-installer row to curl"
ok "full-installer row is left to the dedicated materializer, not restore-IPSW staging"

# --- Case 7 (must still fail): curl exits 0 but the .partial vanished (reaped mid-download).
# The stager must not log DONE or count the build as staged.
C7="$TMP/vanished-partial"
make_case "$C7" "[{\"version\":\"27.9\",\"build\":\"99A1111a\",\"ipsw_url\":\"$SEED_URL\"}]"
set +e
PATH="$C7/stubs:$PATH" HOME="$C7/home" APPLEWORM_MACOS_IPSW_ROOT="$C7/dest" \
  APPLEWORM_MACOS_STAGE_MIN_FREE_GB=0 APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 APPLEWORM_IPSW_REQUIRE_PRESSURE_NORMAL=0 \
  APPLEWORM_TEST_CURL_VANISH=1 \
  bash "$C7/scripts/variant-stage.sh" --platform macos >"$C7/stdout" 2>&1
rc=$?
set -e
[ "$rc" != 0 ] || fail "case7 must exit nonzero when the downloaded partial vanished: $(cat "$C7/stdout")"
grep -q "DONE: staged" "$C7/stdout" && fail "case7 logged DONE for an IPSW that does not exist: $(cat "$C7/stdout")"
grep -q "vanished before promotion" "$C7/stdout" || fail "case7 lost the typed vanished-partial error: $(cat "$C7/stdout")"
ok "vanished in-flight partial is reported as a failure, never DONE"

echo "PASS ${PASS}/7 scripts/test-variant-stage-url-download.sh"
