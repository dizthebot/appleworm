#!/bin/bash
# Paired adversarial coverage for the tart-restore-stage AppleDB URL resolver.
#
# Failure this reproduces: the curated manifest data/intel/macos_variant_targets.json has no
# row for the host build after every OS bump, so the stager aborted, tart-base-refresh had no
# exact restore IPSW, and the target-exact Tart doctor gate stayed red (26A5388g, 26A5416b,
# 26A5421a). The stager must resolve+persist the exact URL from AppleDB instead of aborting,
# and must download the resolved CDN URL rather than the ipsw.me API that 404s on seed builds.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PASS=0

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { PASS=$((PASS + 1)); echo "ok - $*"; }

VERSION="27.9"
BUILD="99A1234z"
FILENAME="UniversalMac_${VERSION}_${BUILD}_Restore.ipsw"
URL="https://updates.cdn-apple.com/2026SummerSeed/deadbeef/${FILENAME}"
PAYLOAD="appleworm-test-restore-ipsw-payload"
SHA="$(printf '%s' "$PAYLOAD" | shasum -a 256 | awk '{print $1}')"

# Build an isolated ROOT so the stager never touches the live repo logs/work/manifest.
make_case() {
  local dir="$1" manifest_json="$2" appledb_json="$3"
  mkdir -p "$dir/scripts" "$dir/data/intel" "$dir/work" "$dir/logs" "$dir/stubs" "$dir/home" "$dir/dest"
  cp "$ROOT/scripts/tart-restore-stage.sh" "$dir/scripts/tart-restore-stage.sh"
  cp "$ROOT/scripts/stage-download-headroom-lib.sh" "$dir/scripts/"
  # The stager resolves through the shared AppleDB producer rather than an inline copy, so the
  # sandbox must carry it too; a sandbox missing it would silently exercise the abort path.
  cp "$ROOT/scripts/appledb-resolve-ipsw.py" "$dir/scripts/appledb-resolve-ipsw.py"
  # appledb-resolve-ipsw.py imports the shared Apple build-order parser; keep this isolated
  # fixture dependency-complete so the test fails only on URL-resolution behavior.
  cp "$ROOT/scripts/apple_build_order.py" "$dir/scripts/apple_build_order.py"
  printf '%s\n' "$manifest_json" >"$dir/data/intel/macos_variant_targets.json"
  printf '%s\n' "$appledb_json" >"$dir/appledb.json"
  printf '%s' "$PAYLOAD" >"$dir/payload"

  cat >"$dir/stubs/sw_vers" <<EOF
#!/bin/bash
case "\${1:-}" in
  -productVersion) echo "$VERSION" ;;
  -buildVersion) echo "$BUILD" ;;
esac
EOF

  # The AppleDB producer records every invocation so a test can assert it was NOT consulted
  # when the manifest already answers the question.
  cat >"$dir/stubs/ipsw" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >>"$dir/appledb.calls"
if [ -s "$dir/appledb.json" ]; then cat "$dir/appledb.json"; fi
EOF

  cat >"$dir/stubs/curl" <<EOF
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
[ -n "\$out" ] || exit 1
cat "$dir/payload" >"\$out"
EOF
  chmod +x "$dir/stubs/sw_vers" "$dir/stubs/ipsw" "$dir/stubs/curl"
}

run_case() {
  local dir="$1"
  set +e
  PATH="$dir/stubs:$PATH" HOME="$dir/home" \
    APPLEWORM_MACOS_IPSW_ROOT="$dir/dest" \
    APPLEWORM_TART_RESTORE_STAGE_MIN_FREE_GB=0 \
    bash "$dir/scripts/tart-restore-stage.sh" --force >"$dir/stdout" 2>&1
  local rc=$?
  set -e
  echo "$rc"
}

# Explicit-target runs deliberately do NOT pass --force: bypassing the global cooldown for a
# requested train is part of the contract under test.
run_case_args() {
  local dir="$1"; shift
  local floor="$1"; shift
  set +e
  PATH="$dir/stubs:$PATH" HOME="$dir/home" \
    APPLEWORM_MACOS_IPSW_ROOT="$dir/dest" \
    APPLEWORM_TART_RESTORE_STAGE_MIN_FREE_GB="$floor" \
    bash "$dir/scripts/tart-restore-stage.sh" "$@" >"$dir/stdout" 2>&1
  local rc=$?
  set -e
  echo "$rc"
}

EMPTY_MANIFEST='[{"title":"other","version":"26.6","build":"25G72","source":"x","ipsw_url":"https://example.invalid/UniversalMac_26.6_25G72_Restore.ipsw"}]'
APPLEDB_HIT="$(printf '[{"hashes":{"sha2-256":"%s"},"links":[{"url":"https://example.invalid/UniversalMac_1.0_AAA_Restore.ipsw","active":true},{"url":"%s","active":true}]}]' "$SHA" "$URL")"
APPLEDB_MISS='[{"hashes":{"sha2-256":""},"links":[{"url":"https://example.invalid/UniversalMac_1.0_AAA_Restore.ipsw","active":true}]}]'

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- Case 1 (RED before the fix): host build absent from the manifest, present in AppleDB.
C1="$TMP/resolve"
make_case "$C1" "$EMPTY_MANIFEST" "$APPLEDB_HIT"
rc="$(run_case "$C1")"
[ "$rc" = 0 ] || fail "case1 expected exit 0, got $rc: $(cat "$C1/stdout")"
grep -q "RESOLVE: ${VERSION} (${BUILD}) has no ipsw_url" "$C1/stdout" || fail "case1 missing RESOLVE log: $(cat "$C1/stdout")"
grep -q "RESOLVED: ${VERSION} (${BUILD}) -> ${URL}" "$C1/stdout" || fail "case1 missing RESOLVED log: $(cat "$C1/stdout")"
grep -q "sha256 verified" "$C1/stdout" || fail "case1 did not verify sha256: $(cat "$C1/stdout")"
grep -q "DONE: staged exact host restore IPSW" "$C1/stdout" || fail "case1 did not stage: $(cat "$C1/stdout")"
[ -f "$C1/dest/$VERSION/$FILENAME" ] || fail "case1 staged IPSW missing"
[ ! -f "$C1/dest/$VERSION/$FILENAME.partial" ] || fail "case1 left a .partial behind"
grep -qx "$URL" "$C1/curl.calls" || fail "case1 did not download the resolved CDN URL"
python3 - "$C1/data/intel/macos_variant_targets.json" "$VERSION" "$BUILD" "$URL" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
row = next((r for r in rows if r.get("version") == sys.argv[2] and r.get("build") == sys.argv[3]), None)
assert row is not None, "resolved row was not persisted into the manifest"
assert row.get("ipsw_url") == sys.argv[4], f"persisted url mismatch: {row.get('ipsw_url')}"
assert "appledb" in row.get("source", ""), f"persisted row lost provenance: {row.get('source')}"
assert any(r.get("build") == "25G72" for r in rows), "persisting the new row dropped existing rows"
PY
ok "missing host-build row is resolved from AppleDB, persisted with provenance, and staged"

# --- Case 2 (must still fail): build genuinely unpublished. No bogus row, no download.
C2="$TMP/absent"
make_case "$C2" "$EMPTY_MANIFEST" "$APPLEDB_MISS"
rc="$(run_case "$C2")"
[ "$rc" = 1 ] || fail "case2 expected exit 1, got $rc: $(cat "$C2/stdout")"
grep -q "ABORT: no IPSW URL for ${VERSION} (${BUILD})" "$C2/stdout" || fail "case2 lost the abort: $(cat "$C2/stdout")"
[ ! -f "$C2/curl.calls" ] || fail "case2 downloaded something despite having no URL"
python3 - "$C2/data/intel/macos_variant_targets.json" "$BUILD" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
assert not any(r.get("build") == sys.argv[2] for r in rows), "unresolvable build must not be written to the manifest"
PY
ok "unpublished build still aborts and never fabricates a manifest row"

# --- Case 3 (opposite edge): manifest already answers -> AppleDB producer must not be called.
C3="$TMP/manifest-hit"
PRESEEDED="$(printf '[{"title":"t","version":"%s","build":"%s","source":"curated","ipsw_url":"%s"}]' "$VERSION" "$BUILD" "$URL")"
make_case "$C3" "$PRESEEDED" "$APPLEDB_HIT"
rc="$(run_case "$C3")"
[ "$rc" = 0 ] || fail "case3 expected exit 0, got $rc: $(cat "$C3/stdout")"
[ ! -f "$C3/appledb.calls" ] || fail "case3 queried AppleDB even though the manifest had the URL"
grep -q "DONE: staged exact host restore IPSW" "$C3/stdout" || fail "case3 did not stage: $(cat "$C3/stdout")"
grep -qx "$URL" "$C3/curl.calls" || fail "case3 did not use the curated manifest URL"
python3 - "$C3/data/intel/macos_variant_targets.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
assert rows[0]["source"] == "curated", "curated provenance must not be overwritten when no resolve happened"
PY
ok "curated manifest URL is used directly; AppleDB is not consulted and provenance is preserved"

# --- Case 4 (must still fail): AppleDB sha256 does not match the delivered bytes.
C4="$TMP/corrupt"
make_case "$C4" "$EMPTY_MANIFEST" "$APPLEDB_HIT"
printf '%s' "tampered-bytes" >"$C4/payload"
rc="$(run_case "$C4")"
[ "$rc" = 1 ] || fail "case4 expected exit 1, got $rc: $(cat "$C4/stdout")"
grep -q "sha256 mismatch" "$C4/stdout" || fail "case4 accepted corrupt bytes: $(cat "$C4/stdout")"
[ ! -f "$C4/dest/$VERSION/$FILENAME" ] || fail "case4 promoted a corrupt IPSW"
[ ! -f "$C4/dest/$VERSION/$FILENAME.partial" ] || fail "case4 kept the corrupt partial"
ok "sha256 mismatch discards the partial and never promotes a corrupt restore IPSW"

# --- Case 5 (neighboring valid behavior): already-staged IPSW short-circuits before any network.
C5="$TMP/already"
make_case "$C5" "$EMPTY_MANIFEST" "$APPLEDB_HIT"
mkdir -p "$C5/dest/$VERSION"
printf '%s' "$PAYLOAD" >"$C5/dest/$VERSION/$FILENAME"
rc="$(run_case "$C5")"
[ "$rc" = 0 ] || fail "case5 expected exit 0, got $rc: $(cat "$C5/stdout")"
grep -q "OK: exact host restore IPSW already staged" "$C5/stdout" || fail "case5 lost the already-staged short circuit: $(cat "$C5/stdout")"
[ ! -f "$C5/curl.calls" ] || fail "case5 re-downloaded an already-staged IPSW"
[ ! -f "$C5/appledb.calls" ] || fail "case5 queried AppleDB for an already-staged IPSW"
ok "already-staged host IPSW still short-circuits without AppleDB or download"

# --- Case 6 (RED before explicit targets): stage a NON-host train on request.
# Before this, sw_vers was the only reachable train, so a pre-fix cve-victim base had no
# producer and its request rotted as prose under work/overseer-source-requests/.
C6="$TMP/explicit-train"
VICTIM_VERSION="26.6"
VICTIM_BUILD="25G72"
VICTIM_FILE="UniversalMac_${VICTIM_VERSION}_${VICTIM_BUILD}_Restore.ipsw"
VICTIM_URL="https://example.invalid/${VICTIM_FILE}"
make_case "$C6" "$EMPTY_MANIFEST" "$APPLEDB_HIT"
# A fresh global cooldown stamp: a host-build attempt must not swallow a requested train.
date +%s >"$C6/work/tart-restore-stage.last"
rc="$(run_case_args "$C6" 0 --version "$VICTIM_VERSION" --build "$VICTIM_BUILD")"
[ "$rc" = 0 ] || fail "case6 expected exit 0, got $rc: $(cat "$C6/stdout")"
grep -q "TARGET: explicit restore train ${VICTIM_VERSION} (${VICTIM_BUILD}); host is ${VERSION} (${BUILD})" "$C6/stdout" || fail "case6 did not target the requested train: $(cat "$C6/stdout")"
grep -q "cooldown active" "$C6/stdout" && fail "case6 let the global host cooldown swallow an explicit request"
[ -f "$C6/dest/$VICTIM_VERSION/$VICTIM_FILE" ] || fail "case6 did not stage the requested train"
[ ! -f "$C6/dest/$VERSION/$FILENAME" ] || fail "case6 staged the host train instead of the requested one"
grep -qx "$VICTIM_URL" "$C6/curl.calls" || fail "case6 downloaded the wrong URL: $(cat "$C6/curl.calls" 2>/dev/null)"
ok "explicit --version/--build stages the requested non-host train and bypasses the host cooldown"

# --- Case 7 (must still reclaim, must never self-destruct): a victim train on the SAME
# version as the host must not let reclaim delete the live host restore image.
C7="$TMP/reclaim-guard"
SAME_VER_BUILD="99B999z"
SAME_VER_FILE="UniversalMac_${VERSION}_${SAME_VER_BUILD}_Restore.ipsw"
SUPERSEDED_BUILD="88Z1z"
SUPERSEDED_FILE="UniversalMac_${VERSION}_${SUPERSEDED_BUILD}_Restore.ipsw"
C7_MANIFEST="$(printf '[{"title":"t","version":"%s","build":"%s","source":"curated","ipsw_url":"https://example.invalid/%s"}]' "$VERSION" "$SAME_VER_BUILD" "$SAME_VER_FILE")"
make_case "$C7" "$C7_MANIFEST" "$APPLEDB_HIT"
mkdir -p "$C7/dest/$VERSION"
printf 'host' >"$C7/dest/$VERSION/$FILENAME"
printf 'old' >"$C7/dest/$VERSION/$SUPERSEDED_FILE"
# Both candidates have a complete extracted cache, so the ONLY thing separating them is the
# host-build guard.
for b in "$BUILD" "$SUPERSEDED_BUILD"; do
  mkdir -p "$C7/work/variant-diff/old/${b}__MacOS"
  printf 'c' >"$C7/work/variant-diff/old/${b}__MacOS/dyld_shared_cache_arm64e"
  printf 'c' >"$C7/work/variant-diff/old/${b}__MacOS/dyld_shared_cache_arm64e.01"
done
rc="$(run_case_args "$C7" 99999999 --version "$VERSION" --build "$SAME_VER_BUILD")"
[ "$rc" = 0 ] || fail "case7 expected exit 0 (defer under floor), got $rc: $(cat "$C7/stdout")"
[ -f "$C7/dest/$VERSION/$FILENAME" ] || fail "case7 reclaimed the LIVE HOST restore IPSW while staging a victim train"
grep -q "KEEP: ${VERSION} (${BUILD}) is the live host restore IPSW" "$C7/stdout" || fail "case7 lost the host-build keep log: $(cat "$C7/stdout")"
[ ! -f "$C7/dest/$VERSION/$SUPERSEDED_FILE" ] || fail "case7 stopped reclaiming genuinely superseded images"
grep -q "RECLAIM: removed superseded ${VERSION} (${SUPERSEDED_BUILD})" "$C7/stdout" || fail "case7 did not reclaim the superseded image: $(cat "$C7/stdout")"
ok "reclaim still drops superseded images but never the live host restore IPSW"

# --- Case 8 (RED before sorted persist): an explicit HISTORICAL train absent from the manifest
# must be persisted at its build-ordered position, never prepended above newer builds. Every
# adjacency-pairing consumer (variant-refresh pair loop, kernel diff scheduler, pipeline pair
# builder) reads the manifest newest-first. Measured 2026-12-13: staging the 27.2 (26B118)
# cve-victim base prepended it above 27.3 (26C5056a) and minted the inverted pair
# old=26C5056a new=26B118.
C8="$TMP/explicit-train-sorted"
HIST_VERSION="27.0"
HIST_BUILD="26A100"
HIST_FILE="UniversalMac_${HIST_VERSION}_${HIST_BUILD}_Restore.ipsw"
HIST_URL="https://updates.cdn-apple.com/2026FallFCS/cafe/${HIST_FILE}"
C8_MANIFEST="$(printf '[{"title":"host","version":"%s","build":"%s","source":"curated","ipsw_url":"%s"},{"title":"old","version":"26.6","build":"25G72","source":"curated","ipsw_url":"https://example.invalid/UniversalMac_26.6_25G72_Restore.ipsw"}]' "$VERSION" "$BUILD" "$URL")"
C8_APPLEDB="$(printf '[{"hashes":{"sha2-256":"%s"},"links":[{"url":"%s","active":true}]}]' "$SHA" "$HIST_URL")"
make_case "$C8" "$C8_MANIFEST" "$C8_APPLEDB"
rc="$(run_case_args "$C8" 0 --version "$HIST_VERSION" --build "$HIST_BUILD")"
[ "$rc" = 0 ] || fail "case8 expected exit 0, got $rc: $(cat "$C8/stdout")"
grep -q "RESOLVED: ${HIST_VERSION} (${HIST_BUILD})" "$C8/stdout" || fail "case8 did not resolve+persist the historical train: $(cat "$C8/stdout")"
python3 - "$C8/data/intel/macos_variant_targets.json" "$BUILD" "$HIST_BUILD" <<'PY8'
import json, sys
rows = json.load(open(sys.argv[1]))
order = [r.get("build") for r in rows]
want = [sys.argv[2], sys.argv[3], "25G72"]
assert order == want, f"historical train persisted out of build order: {order} (want {want})"
PY8
ok "explicit historical train is persisted in build order, never prepended above newer builds"

echo "PASS ${PASS}/8 scripts/test-tart-restore-stage-url-resolution.sh"
