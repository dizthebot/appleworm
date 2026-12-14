#!/bin/bash
# Paired adversarial coverage for the tart-restore-stage superseded-IPSW reclaim.
#
# Failure this reproduces: every host build bump adds a ~22GB restore IPSW under
# $DEST_ROOT/$version and nothing ever removed the predecessor, so free disk fell
# monotonically until the stager's disk floor became permanently unreachable. The lane then
# logged DEFER on every run (98GB free for 26A5416b, 89GB for 26A5421a), tart-base-refresh
# aborted with no exact restore IPSW, and every SIP-on / verify-vm capability gate stayed
# blocked. The stager must reclaim superseded same-train restore IPSWs whose dyld cache is
# already staged complete, and must never touch anything else.
set -euo pipefail
# These cases pin the bare-floor and reclaim mechanics. Download-size headroom has its own
# coverage in scripts/test-stage-download-headroom.sh, so zero the size estimate here (the stub
# curl answers no HEAD) to keep the floor arithmetic these cases assert unchanged.
export APPLEWORM_MACOS_IPSW_EST_GB=0

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
PASS=0

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { PASS=$((PASS + 1)); echo "ok - $*"; }

VERSION="27.9"
BUILD="99A1234z"
FILENAME="UniversalMac_${VERSION}_${BUILD}_Restore.ipsw"
URL="https://updates.cdn-apple.com/2026SummerSeed/deadbeef/${FILENAME}"
PAYLOAD="appleworm-test-restore-ipsw-payload"

# Each staged restore IPSW notionally occupies this much disk, so the df stub reports more
# free space as the reclaim removes them. That is what lets a test observe the loop actually
# reaching the floor instead of only observing that a file vanished.
GB_PER_IPSW=25

make_case() {
  local dir="$1" empty_free_gb="$2"
  mkdir -p "$dir/scripts" "$dir/data/intel" "$dir/work" "$dir/logs" "$dir/stubs" "$dir/home" "$dir/dest"
  cp "$ROOT/scripts/tart-restore-stage.sh" "$dir/scripts/tart-restore-stage.sh"
  cp "$ROOT/scripts/stage-download-headroom-lib.sh" "$dir/scripts/"
  printf '[{"title":"t","version":"%s","build":"%s","source":"curated","ipsw_url":"%s"}]\n' \
    "$VERSION" "$BUILD" "$URL" >"$dir/data/intel/macos_variant_targets.json"
  printf '%s' "$PAYLOAD" >"$dir/payload"
  printf '%s\n' "$empty_free_gb" >"$dir/df.empty"

  cat >"$dir/stubs/sw_vers" <<EOF
#!/bin/bash
case "\${1:-}" in
  -productVersion) echo "$VERSION" ;;
  -buildVersion) echo "$BUILD" ;;
esac
EOF

  # free = free-if-no-IPSWs-staged - ${GB_PER_IPSW} * (restore IPSWs currently on disk).
  cat >"$dir/stubs/df" <<EOF
#!/bin/bash
present=\$(find "$dir/dest" -name 'UniversalMac_*_Restore.ipsw' 2>/dev/null | wc -l | tr -d ' ')
free=\$(( \$(cat "$dir/df.empty") - $GB_PER_IPSW * present ))
echo "Filesystem 1G-blocks Used Avail Capacity Mounted on"
echo "/dev/disk0s1 1000 900 \$free 90% /System/Volumes/Data"
EOF

  cat >"$dir/stubs/curl" <<EOF
#!/bin/bash
out=""
url=""
# The size-probe HEAD is not a download: fail it so the stager uses its estimate, and keep it
# out of curl.calls, which cases assert on to prove no bytes were requested.
case " \$* " in *" -fsIL "*) exit 1 ;; esac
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
  chmod +x "$dir/stubs/sw_vers" "$dir/stubs/df" "$dir/stubs/curl"
}

# Stage a superseded restore IPSW for build $2 under version dir $3, with mtime $4.
stage_ipsw() {
  local dir="$1" b="$2" v="$3" stamp="$4"
  mkdir -p "$dir/dest/$v"
  printf 'restore-bytes' >"$dir/dest/$v/UniversalMac_${v}_${b}_Restore.ipsw"
  touch -t "$stamp" "$dir/dest/$v/UniversalMac_${v}_${b}_Restore.ipsw"
}

# Stage the extracted dyld cache that makes build $2's raw IPSW redundant.
# complete=1 writes the main cache plus a .01 subcache; complete=0 writes only the main file,
# which must NOT be treated as a safe-to-delete extraction.
stage_cache() {
  local dir="$1" b="$2" complete="$3"
  local d="$dir/work/variant-diff/old/${b}__MacOS"
  mkdir -p "$d"
  printf 'cache' >"$d/dyld_shared_cache_arm64e"
  [ "$complete" = 1 ] && printf 'sub' >"$d/dyld_shared_cache_arm64e.01"
  return 0
}

run_case() {
  local dir="$1" floor="$2"
  set +e
  PATH="$dir/stubs:$PATH" HOME="$dir/home" \
    APPLEWORM_MACOS_IPSW_ROOT="$dir/dest" \
    APPLEWORM_TART_RESTORE_STAGE_MIN_FREE_GB="$floor" \
    bash "$dir/scripts/tart-restore-stage.sh" --force >"$dir/stdout" 2>&1
  local rc=$?
  set -e
  echo "$rc"
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- Case 1 (RED before the fix): two superseded same-train IPSWs, both already extracted,
# free below the floor. Pre-fix this logged DEFER forever. Post-fix both are reclaimed and
# the exact host IPSW stages.
C1="$TMP/deadlock"
make_case "$C1" 130
stage_ipsw "$C1" "99A1000a" "$VERSION" 202601010101
stage_ipsw "$C1" "99A1100b" "$VERSION" 202602010101
stage_cache "$C1" "99A1000a" 1
stage_cache "$C1" "99A1100b" 1
rc="$(run_case "$C1" 120)"
[ "$rc" = 0 ] || fail "case1 expected exit 0, got $rc: $(cat "$C1/stdout")"
grep -q "DEFER:" "$C1/stdout" && fail "case1 still DEFERs after reclaim: $(cat "$C1/stdout")"
grep -q "RECLAIM: removed superseded ${VERSION} (99A1000a)" "$C1/stdout" || fail "case1 did not reclaim the oldest: $(cat "$C1/stdout")"
grep -q "RECLAIM: removed superseded ${VERSION} (99A1100b)" "$C1/stdout" || fail "case1 did not reclaim the second: $(cat "$C1/stdout")"
grep -q "RECLAIM: free 130GB now meets disk floor 120GB" "$C1/stdout" || fail "case1 never reported reaching the floor: $(cat "$C1/stdout")"
[ ! -f "$C1/dest/$VERSION/UniversalMac_${VERSION}_99A1000a_Restore.ipsw" ] || fail "case1 left the oldest superseded IPSW"
grep -q "DONE: staged exact host restore IPSW" "$C1/stdout" || fail "case1 did not stage the host IPSW: $(cat "$C1/stdout")"
[ -f "$C1/dest/$VERSION/$FILENAME" ] || fail "case1 host IPSW missing after reclaim"
ok "superseded extracted IPSWs are reclaimed until the floor is met, unblocking the host stage"

# --- Case 2 (must still fail): superseded IPSWs whose dyld cache is NOT staged complete are
# the only remaining copy of those bytes. They must survive and the stager must still DEFER.
C2="$TMP/only-copy"
make_case "$C2" 130
stage_ipsw "$C2" "99A1000a" "$VERSION" 202601010101
stage_ipsw "$C2" "99A1100b" "$VERSION" 202602010101
stage_cache "$C2" "99A1000a" 0   # main cache present, no .01 subcache -> incomplete
# 99A1100b has no staged cache at all
rc="$(run_case "$C2" 120)"
[ "$rc" = 0 ] || fail "case2 expected exit 0, got $rc: $(cat "$C2/stdout")"
grep -q "DEFER: free 80GB - expected 0GB (+0GB extraction scratch) below disk floor 120GB" "$C2/stdout" || fail "case2 lost the DEFER: $(cat "$C2/stdout")"
grep -q "RECLAIM:" "$C2/stdout" && fail "case2 reclaimed a build whose bytes are not extracted: $(cat "$C2/stdout")"
grep -q "KEEP: ${VERSION} (99A1000a)" "$C2/stdout" || fail "case2 did not log the incomplete-cache keep: $(cat "$C2/stdout")"
grep -q "KEEP: ${VERSION} (99A1100b)" "$C2/stdout" || fail "case2 did not log the no-cache keep: $(cat "$C2/stdout")"
[ -f "$C2/dest/$VERSION/UniversalMac_${VERSION}_99A1000a_Restore.ipsw" ] || fail "case2 deleted an incompletely-extracted IPSW"
[ -f "$C2/dest/$VERSION/UniversalMac_${VERSION}_99A1100b_Restore.ipsw" ] || fail "case2 deleted an unextracted IPSW"
[ ! -f "$C2/curl.calls" ] || fail "case2 downloaded despite being below the floor"
ok "an IPSW without a complete staged dyld cache is never reclaimed and the DEFER still fires"

# --- Case 3 (opposite edge): historical CVE-victim trains live under other version
# directories. Even fully extracted, they are out of scope and must survive.
C3="$TMP/other-train"
make_case "$C3" 130
stage_ipsw "$C3" "25G72" "26.6" 202601010101
stage_cache "$C3" "25G72" 1
rc="$(run_case "$C3" 120)"
[ "$rc" = 0 ] || fail "case3 expected exit 0, got $rc: $(cat "$C3/stdout")"
grep -q "RECLAIM:" "$C3/stdout" && fail "case3 reclaimed a historical train: $(cat "$C3/stdout")"
[ -f "$C3/dest/26.6/UniversalMac_26.6_25G72_Restore.ipsw" ] || fail "case3 deleted a historical victim IPSW"
grep -q "DEFER: free 105GB - expected 0GB (+0GB extraction scratch) below disk floor 120GB" "$C3/stdout" || fail "case3 lost the DEFER: $(cat "$C3/stdout")"
ok "restore IPSWs on other version trains are out of reclaim scope and survive"

# --- Case 4 (opposite edge): the reclaim is need-driven. Once the floor is met it stops, so
# a still-useful superseded image is not deleted for nothing.
C4="$TMP/stop-at-floor"
make_case "$C4" 130
stage_ipsw "$C4" "99A1000a" "$VERSION" 202601010101
stage_ipsw "$C4" "99A1100b" "$VERSION" 202602010101
stage_cache "$C4" "99A1000a" 1
stage_cache "$C4" "99A1100b" 1
rc="$(run_case "$C4" 100)"
[ "$rc" = 0 ] || fail "case4 expected exit 0, got $rc: $(cat "$C4/stdout")"
grep -q "RECLAIM: removed superseded ${VERSION} (99A1000a)" "$C4/stdout" || fail "case4 did not reclaim oldest-first: $(cat "$C4/stdout")"
grep -q "RECLAIM: removed superseded ${VERSION} (99A1100b)" "$C4/stdout" && fail "case4 kept deleting past the floor: $(cat "$C4/stdout")"
[ -f "$C4/dest/$VERSION/UniversalMac_${VERSION}_99A1100b_Restore.ipsw" ] || fail "case4 deleted the newer superseded IPSW after the floor was already met"
grep -q "DONE: staged exact host restore IPSW" "$C4/stdout" || fail "case4 did not stage: $(cat "$C4/stdout")"
ok "reclaim removes oldest-first and stops the moment the disk floor is met"

# --- Case 5 (neighboring valid behavior): above the floor, no reclaim runs at all.
C5="$TMP/above-floor"
make_case "$C5" 130
stage_ipsw "$C5" "99A1000a" "$VERSION" 202601010101
stage_cache "$C5" "99A1000a" 1
rc="$(run_case "$C5" 50)"
[ "$rc" = 0 ] || fail "case5 expected exit 0, got $rc: $(cat "$C5/stdout")"
grep -q "RECLAIM:" "$C5/stdout" && fail "case5 reclaimed while already above the floor: $(cat "$C5/stdout")"
grep -q "KEEP:" "$C5/stdout" && fail "case5 evaluated candidates while already above the floor: $(cat "$C5/stdout")"
[ -f "$C5/dest/$VERSION/UniversalMac_${VERSION}_99A1000a_Restore.ipsw" ] || fail "case5 deleted an IPSW with no disk pressure"
grep -q "DONE: staged exact host restore IPSW" "$C5/stdout" || fail "case5 did not stage: $(cat "$C5/stdout")"
ok "no disk pressure means no reclaim; superseded images are kept until the floor demands space"

# --- Case 6 (second instance of the same class): an interrupted download leaves a .partial
# that itself eats the headroom the floor demands, and with nothing left to reclaim the lane
# would DEFER forever on its own progress. A partial for the exact target must resume.
C6="$TMP/resume-partial"
make_case "$C6" 130
stage_ipsw "$C6" "99A1000a" "$VERSION" 202601010101   # unextracted -> not reclaimable
mkdir -p "$C6/dest/$VERSION"
printf 'half' >"$C6/dest/$VERSION/$FILENAME.partial"
rc="$(run_case "$C6" 120)"
[ "$rc" = 0 ] || fail "case6 expected exit 0, got $rc: $(cat "$C6/stdout")"
grep -q "RESUME: free 105GB below disk floor 120GB but ${FILENAME}.partial is in flight" "$C6/stdout" || fail "case6 did not resume the in-flight partial: $(cat "$C6/stdout")"
grep -q "DEFER:" "$C6/stdout" && fail "case6 deferred on its own download progress: $(cat "$C6/stdout")"
grep -q "DONE: staged exact host restore IPSW" "$C6/stdout" || fail "case6 did not finish the resumed download: $(cat "$C6/stdout")"
[ -f "$C6/dest/$VERSION/$FILENAME" ] || fail "case6 host IPSW missing"
ok "an in-flight partial for the exact host build resumes instead of deferring on its own progress"

# --- Case 7 (must still fail): a partial belonging to some other build is not this download's
# progress and must not buy a floor bypass.
C7="$TMP/foreign-partial"
make_case "$C7" 130
stage_ipsw "$C7" "99A1000a" "$VERSION" 202601010101
mkdir -p "$C7/dest/$VERSION"
printf 'half' >"$C7/dest/$VERSION/UniversalMac_${VERSION}_99A9999z_Restore.ipsw.partial"
rc="$(run_case "$C7" 120)"
[ "$rc" = 0 ] || fail "case7 expected exit 0, got $rc: $(cat "$C7/stdout")"
grep -q "DEFER: free 105GB - expected 0GB (+0GB extraction scratch) below disk floor 120GB" "$C7/stdout" || fail "case7 lost the DEFER: $(cat "$C7/stdout")"
grep -q "RESUME:" "$C7/stdout" && fail "case7 let a foreign partial bypass the floor: $(cat "$C7/stdout")"
[ ! -f "$C7/curl.calls" ] || fail "case7 downloaded despite being below the floor"
ok "a partial for a different build never bypasses the disk floor"

echo "PASS ${PASS}/7 scripts/test-tart-restore-stage-reclaim.sh"
