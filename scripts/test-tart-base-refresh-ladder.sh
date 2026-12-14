#!/bin/bash
# Paired adversarial coverage for the SIP-on provisioning ladder in
# scripts/tart-base-refresh.sh.
#
# RED case: a failing registry source must NOT be terminal — the ladder must
# descend to the staged-IPSW Packer rung. Before the ladder, every rung failure
# was `exit 1`, so a permanently-wrong registry source made the only rung that
# can build a beta host build unreachable.
#
# Opposite-edge cases: a healthy registry source still short-circuits without
# touching packer; the softwareupdate rung is still tried before the IPSW rung
# for non-managed fallback bases; stale APPLEWORM-managed macOS SIP bases are skipped
# because tart-guard refuses to clone them; raw `--from-ipsw` stays gated behind
# ALLOW_IPSW_CREATE=1; and the blocker JSON keeps the shape consumed by
# cmd/appleworm-mem/doctor_tart.go and
# runner/pipeline-metrics.mjs.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/root/work" "$TMP/root/logs" "$TMP/root/scripts" "$TMP/bin"
: >"$TMP/root/scripts/tart-sipon-ipsw.pkr.hcl"
printf '#!/bin/bash\n' >"$TMP/root/scripts/tart-guest-bootstrap.sh"
cp "$ROOT/scripts/bounded-command.sh" "$TMP/root/scripts/bounded-command.sh"
cp "$ROOT/scripts/packer-stall-guard.sh" "$TMP/root/scripts/packer-stall-guard.sh"
chmod +x "$TMP/root/scripts/bounded-command.sh"
: >"$TMP/fake.ipsw"
cat >"$TMP/root/scripts/tart-restore-stage.sh" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$APPLEWORM_TEST_RESTORE_CALLS"
version=""
build=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) version="${2:-}"; shift 2 ;;
    --build) build="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$version" ] && [ -n "$build" ] || exit 2
out="$APPLEWORM_MACOS_IPSW_ROOT/$version"
mkdir -p "$out"
: >"$out/UniversalMac_${version}_${build}_Restore.ipsw"
EOF
chmod +x "$TMP/root/scripts/tart-restore-stage.sh"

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
if [ "${1:-}" = "validate" ]; then
  exit "${APPLEWORM_TEST_PACKER_VALIDATE_RC:-0}"
fi
if [ "${1:-}" = "init" ]; then
  exit "${APPLEWORM_TEST_PACKER_INIT_RC:-0}"
fi
if [ "${1:-}" = "build" ] && [ -n "${APPLEWORM_TEST_PACKER_SLEEP:-}" ]; then
  sleep "$APPLEWORM_TEST_PACKER_SLEEP"
fi
# Real packer writes its build log to PACKER_LOG_PATH; the rung classifier reads
# that log to tell an externally-cancelled build from a template failure.
if [ -n "${APPLEWORM_TEST_PACKER_LOG_BODY:-}" ] && [ -n "${PACKER_LOG_PATH:-}" ]; then
  printf '%s\n' "$APPLEWORM_TEST_PACKER_LOG_BODY" >>"$PACKER_LOG_PATH"
fi
exit "${APPLEWORM_TEST_PACKER_RC:-0}"
EOF
chmod +x "$TMP/bin/packer"

# case_name verify_rc allow_ipsw_create packer_present fallback_base expect_rc
run_case() {
  name="$1"; verify_rc="$2"; allow_create="$3"; packer_present="$4"; fallback="$5"
  export APPLEWORM_TEST_TART_CALLS="$TMP/$name.tart.calls"
  export APPLEWORM_TEST_PACKER_CALLS="$TMP/$name.packer.calls"
  : >"$APPLEWORM_TEST_TART_CALLS"
  : >"$APPLEWORM_TEST_PACKER_CALLS"
  rm -f "$TMP/root/work/tart-base-refresh.blocker.json"
  # the candidate name (and so the packer log path) is PID-derived and identical
  # across cases in one test run; drop stale packer logs so each case classifies
  # from its own log only.
  rm -f "$TMP/root/logs"/tart-sipon-ipsw-*.log "$TMP/root/logs"/tart-sipoff-recovery-*.log
  binpath="$TMP/bin"
  if [ "$packer_present" != "1" ]; then
    mkdir -p "$TMP/bin-nopacker"
    ln -sf "$TMP/bin/tart" "$TMP/bin-nopacker/tart" 2>/dev/null || true
    ln -sf "$TMP/bin/appleworm-mem" "$TMP/bin-nopacker/appleworm-mem" 2>/dev/null || true
    binpath="$TMP/bin-nopacker"
  fi
  set +e
  (
    export PATH="$binpath:/usr/bin:/bin:/usr/sbin:/sbin"
    export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$binpath/appleworm-mem"
    export APPLEWORM_TART_LOCK_ROOT="$TMP/locks"
    export APPLEWORM_TART_CONSOLE_USER="${APPLEWORM_TEST_CONSOLE_USER:-tester}"
    export APPLEWORM_TART_BASE_REFRESH_ALLOW_IPSW_CREATE="$allow_create"
    export APPLEWORM_TART_BASE_REFRESH_IPSW_PACKER_TIMEOUT_SEC="${APPLEWORM_TEST_IPSW_PACKER_TIMEOUT_SEC:-7200}"
    # A packer rc of 1 is the common case, but the build-succeeds/verify-fails
    # path is a distinct rung outcome and must be drivable from a case.
    export APPLEWORM_TEST_PACKER_RC="${APPLEWORM_TEST_PACKER_RC:-1}"
    verify_rc="$verify_rc"; fallback="$fallback"; TMP="$TMP"
    set --
    source "$TMP/refresh-functions.sh"
    safe_delete_candidate() { :; }
    run_tart_locked() { printf 'locked %s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"; return 0; }
    expand_tart_apfs_container() { return 0; }
    softwareupdate_candidate_to_host() { return 0; }
    VERIFY_MISMATCH_DETAIL="${APPLEWORM_TEST_VERIFY_MISMATCH_DETAIL:-}"
    verify_base() { return "$verify_rc"; }
    create_sipon_candidate \
      "macos-27.0-26a5421a-sipon" \
      "27.0" \
      "26A5421a" \
      "$TMP/fake.ipsw" \
      "ghcr.io/example/base:latest" \
      "$fallback"
  )
  CASE_RC=$?
  set -e
}

fail() { echo "FAIL: $*" >&2; exit 1; }

blocker_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get(sys.argv[2],""))' \
    "$TMP/root/work/tart-base-refresh.blocker.json" "$1"
}

# --- RED 0: reject a syntactically invalid template before init/build --------
# A conflict marker once reached `packer build`, consumed a provisioning rung,
# and left doctor red even though the defect was detectable without a VM.
export APPLEWORM_TEST_PACKER_VALIDATE_RC=1
run_case packer-invalid-template 1 0 1 ""
unset APPLEWORM_TEST_PACKER_VALIDATE_RC
[ "$CASE_RC" -eq 1 ] || fail "packer-invalid-template expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-ipsw-packer-template-invalid" ] \
  || fail "invalid template must get a typed preflight blocker, got class=$(blocker_field class)"
grep -q '^validate -syntax-only ' "$TMP/packer-invalid-template.packer.calls" \
  || fail "invalid template was not syntax-validated"
if grep -q '^build ' "$TMP/packer-invalid-template.packer.calls"; then
  fail "invalid template must stop before packer build"
fi

# --- RED: registry verify failure must descend to the IPSW Packer rung --------
run_case red-descend 1 0 1 ""
[ "$CASE_RC" -eq 1 ] || fail "red-descend expected rc=1, got $CASE_RC"
[ -f "$TMP/root/work/tart-base-refresh.blocker.json" ] || fail "red-descend wrote no blocker"
[ "$(blocker_field class)" = "sipon-ipsw-packer-failed" ] \
  || fail "red-descend must end at the packer rung, got class=$(blocker_field class)"
[ "$(blocker_field rungs_attempted)" = "registry,ipsw-packer" ] \
  || fail "red-descend rungs_attempted=$(blocker_field rungs_attempted)"
grep -q . "$TMP/red-descend.packer.calls" || fail "red-descend never invoked packer"
# blocker shape stays compatible with doctor_tart.go / pipeline-metrics.mjs
for field in class reason next_action host_version host_build exact_ipsw_path unix; do
  [ -n "$(blocker_field "$field")" ] || fail "red-descend blocker missing field $field"
done
[ "$(blocker_field host_build)" = "26A5421a" ] || fail "red-descend host_build wrong"
# the packer rung has no registry source, so registry_source must not be claimed
[ -z "$(blocker_field registry_source)" ] || fail "red-descend must not attribute the packer failure to a registry source"
[ "$(blocker_field blocked_registry_source)" = "ghcr.io/example/base:latest" ] \
  || fail "red-descend must preserve the known-bad registry source for the next retry"

# --- RED 1b: an externally cancelled packer build is transient, not a template
# defect. Collapsing it into the durable class routed a bogus "repair the
# .pkr.hcl boot_command" remediation and suppressed the retry that fixes it.
export APPLEWORM_TEST_PACKER_LOG_BODY='==> tart-cli.sipon: Installing OS... 0%
==> tart-cli.sipon: ui error: Cancelling build after receiving terminated
Build '"'"'tart-cli.sipon'"'"' errored after 22 seconds 480 milliseconds: Failed to create a VM: Bad exit status: -1'
run_case packer-interrupted 1 0 1 ""
unset APPLEWORM_TEST_PACKER_LOG_BODY
[ "$CASE_RC" -eq 1 ] || fail "packer-interrupted expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-ipsw-packer-interrupted" ] \
  || fail "cancelled packer build must not be the durable template class, got class=$(blocker_field class)"
case "$(blocker_field next_action)" in
  *repair*) fail "cancelled packer build must not route a template repair: $(blocker_field next_action)" ;;
esac
case "$(blocker_field next_action)" in
  *retry*) : ;;
  *) fail "cancelled packer build must route a retry: $(blocker_field next_action)" ;;
esac
[ "$(blocker_field rungs_attempted)" = "registry,ipsw-packer" ] \
  || fail "packer-interrupted rungs_attempted=$(blocker_field rungs_attempted)"

# --- RED 1b.0: Packer can hang after it asks Tart to shut down the VM. An
# unbounded wait holds the refresh lock forever and keeps APPLEWORM blocked behind an
# action whose external oracle already stopped making progress.
export APPLEWORM_TEST_PACKER_SLEEP=30
export APPLEWORM_TEST_IPSW_PACKER_TIMEOUT_SEC=1
run_case packer-timeout 1 0 1 ""
unset APPLEWORM_TEST_PACKER_SLEEP APPLEWORM_TEST_IPSW_PACKER_TIMEOUT_SEC
[ "$CASE_RC" -eq 1 ] || fail "packer-timeout expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-ipsw-packer-interrupted" ] \
  || fail "timed-out packer build must stay retryable, got class=$(blocker_field class)"
case "$(blocker_field reason)" in
  *"packer_rc=124"*"timeout=1s"*) : ;;
  *) fail "timed-out packer build must record rc=124 and the deadline: $(blocker_field reason)" ;;
esac
grep -q '^DEADLINE_EXCEEDED=1$' "$TMP/root/logs/tart-base-refresh.log" \
  || fail "timed-out packer build must carry the bounded-command oracle marker"
case "$(blocker_field next_action)" in
  *repair*) fail "timed-out packer build must not route a template repair: $(blocker_field next_action)" ;;
esac

# --- RED 1b.1: Tart can also report an interrupted graphics/VNC session as a
# terminated VM plus a closed boot-command socket. That must still route to
# retry, not to source/HCL repair.
export APPLEWORM_TEST_PACKER_LOG_BODY='==> tart-cli.sipon: VM terminated by user action
==> tart-cli.sipon: Failed to run the boot command: write tcp 127.0.0.1:49833->127.0.0.1:55407: use of closed network connection
Build '"'"'tart-cli.sipon'"'"' errored after 27 minutes 16 seconds: Failed to run the boot command: write tcp 127.0.0.1:49833->127.0.0.1:55407: use of closed network connection'
run_case packer-vnc-terminated 1 0 1 ""
unset APPLEWORM_TEST_PACKER_LOG_BODY
[ "$CASE_RC" -eq 1 ] || fail "packer-vnc-terminated expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-ipsw-packer-interrupted" ] \
  || fail "terminated VNC packer build must not be the durable template class, got class=$(blocker_field class)"
case "$(blocker_field next_action)" in
  *repair*) fail "terminated VNC packer build must not route a template repair: $(blocker_field next_action)" ;;
esac
case "$(blocker_field next_action)" in
  *retry*) : ;;
  *) fail "terminated VNC packer build must route a retry: $(blocker_field next_action)" ;;
esac

# --- OPPOSITE EDGE 1a: a genuine build failure with a log present must KEEP the
# durable class and its source-repair next_action.
export APPLEWORM_TEST_PACKER_LOG_BODY='==> tart-cli.sipon: Typing the boot command...
==> tart-cli.sipon: ui error: Timeout waiting for SSH.
Build '"'"'tart-cli.sipon'"'"' errored after 41 minutes 3 seconds: Timeout waiting for SSH.'
run_case packer-real-failure 1 0 1 ""
unset APPLEWORM_TEST_PACKER_LOG_BODY
[ "$CASE_RC" -eq 1 ] || fail "packer-real-failure expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-ipsw-packer-failed" ] \
  || fail "a real packer failure must stay durable, got class=$(blocker_field class)"
case "$(blocker_field next_action)" in
  *repair*) : ;;
  *) fail "a real packer failure must still route a template repair: $(blocker_field next_action)" ;;
esac

# --- RED keybag: console owned by root (no GUI session) must classify as
# session-absent and NOT spend Packer; a logged-in console keeps the packer path.
export APPLEWORM_TEST_CONSOLE_USER=root
run_case keybag-locked 1 0 1 ""
unset APPLEWORM_TEST_CONSOLE_USER
[ "$CASE_RC" -eq 1 ] || fail "keybag-locked expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-host-keybag-locked" ] \
  || fail "root console must classify sipon-host-keybag-locked, got $(blocker_field class)"
[ ! -s "$TMP/keybag-locked.packer.calls" ] || fail "packer must not be invoked when keybag is locked"
case "$(blocker_field next_action)" in
  *"log in"*) : ;;
  *) fail "keybag-locked next_action must name console login: $(blocker_field next_action)" ;;
esac

# --- RED 1c: a packer build that SUCCEEDS but whose candidate fails verification
# is a distinct rung outcome. It used to fall into the `*)` catch-all and be
# recorded as `ipsw-created-guest-agent-verify-failed`, whose next_action tells
# the reader to "implement automated first-boot IPSW provisioning" -- which this
# rung already does (scripts/tart-guest-bootstrap.sh). That misroute sent the
# overseer to build existing capability instead of repairing the bootstrap.
export APPLEWORM_TEST_PACKER_RC=0
export APPLEWORM_TEST_VERIFY_MISMATCH_DETAIL="observed=26.6.2/25G83 target=27.0/26A5421a"
run_case packer-verify-failed 1 0 1 ""
unset APPLEWORM_TEST_PACKER_RC APPLEWORM_TEST_VERIFY_MISMATCH_DETAIL
[ "$CASE_RC" -eq 1 ] || fail "packer-verify-failed expected rc=1, got $CASE_RC"
[ "$(blocker_field class)" = "sipon-ipsw-packer-verify-failed" ] \
  || fail "a verified-failed packer candidate must not reuse the raw-IPSW class, got class=$(blocker_field class)"
[ "$(blocker_field rungs_attempted)" = "registry,ipsw-packer" ] \
  || fail "packer-verify-failed rungs_attempted=$(blocker_field rungs_attempted)"
grep -q . "$TMP/packer-verify-failed.packer.calls" || fail "packer-verify-failed never invoked packer"
case "$(blocker_field next_action)" in
  *"implement automated first-boot IPSW provisioning"*)
    fail "packer verify failure must not route re-implementing provisioning this rung already does: $(blocker_field next_action)" ;;
esac
case "$(blocker_field next_action)" in
  *tart-guest-bootstrap.sh*) : ;;
  *) fail "packer verify failure must name the real repair target: $(blocker_field next_action)" ;;
esac
# the observed-vs-target mismatch is the whole diagnosis; dropping it forces a
# manual log dig on every occurrence.
case "$(blocker_field reason)" in
  *"observed=26.6.2/25G83 target=27.0/26A5421a"*) : ;;
  *) fail "packer verify failure must carry the verify mismatch detail: $(blocker_field reason)" ;;
esac

# --- OPPOSITE EDGE 1: healthy registry source short-circuits ------------------
run_case green-registry 0 0 1 ""
[ "$CASE_RC" -eq 0 ] || fail "green-registry expected rc=0, got $CASE_RC"
[ ! -f "$TMP/root/work/tart-base-refresh.blocker.json" ] || fail "green-registry must not write a blocker"
[ ! -s "$TMP/green-registry.packer.calls" ] || fail "green-registry must not invoke packer"
grep -q "locked rename" "$TMP/green-registry.tart.calls" || fail "green-registry must promote the candidate"

# --- OPPOSITE EDGE 2: non-managed fallback still tries softwareupdate before IPSW --
run_case order-softwareupdate 1 0 1 "external-guest-agent-base"
[ "$CASE_RC" -eq 1 ] || fail "order-softwareupdate expected rc=1, got $CASE_RC"
[ "$(blocker_field rungs_attempted)" = "registry,softwareupdate,ipsw-packer" ] \
  || fail "ladder order wrong: $(blocker_field rungs_attempted)"

# --- RED 2: stale managed macOS bases must not enter softwareupdate rung ------
run_case stale-managed-skip 1 0 1 "macos-27.0-26a5416b-sipon"
[ "$CASE_RC" -eq 1 ] || fail "stale-managed-skip expected rc=1, got $CASE_RC"
[ "$(blocker_field rungs_attempted)" = "registry,ipsw-packer" ] \
  || fail "stale managed base should skip softwareupdate: $(blocker_field rungs_attempted)"

# --- OPPOSITE EDGE 3: raw --from-ipsw stays gated ----------------------------
run_case raw-gated 1 0 0 ""
[ "$CASE_RC" -eq 1 ] || fail "raw-gated expected rc=1, got $CASE_RC"
[ "$(blocker_field rungs_attempted)" = "registry" ] \
  || fail "raw-gated must not attempt an IPSW rung: $(blocker_field rungs_attempted)"
[ "$(blocker_field class)" = "host-exact-guest-agent-source-verify-failed" ] \
  || fail "raw-gated class=$(blocker_field class)"
[ -n "$(blocker_field registry_source)" ] || fail "raw-gated must record the failed registry source"
! grep -q -- "--from-ipsw" "$TMP/raw-gated.tart.calls" || fail "raw-gated must not run tart create --from-ipsw"

# --- RED 3: optional IPSW mode must auto-stage before the Packer rung ---------
export APPLEWORM_TEST_TART_CALLS="$TMP/auto-stage.tart.calls"
export APPLEWORM_TEST_PACKER_CALLS="$TMP/auto-stage.packer.calls"
export APPLEWORM_TEST_RESTORE_CALLS="$TMP/auto-stage.restore.calls"
: >"$APPLEWORM_TEST_TART_CALLS"
: >"$APPLEWORM_TEST_PACKER_CALLS"
: >"$APPLEWORM_TEST_RESTORE_CALLS"
rm -f "$TMP/root/work/tart-base-refresh.blocker.json"
rm -rf "$TMP/auto-stage-ipsw"
set +e
(
  export PATH="$TMP/bin:/usr/bin:/bin:/usr/sbin:/sbin"
  export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks"
  export APPLEWORM_MACOS_IPSW_ROOT="$TMP/auto-stage-ipsw"
  export APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL=1
  export APPLEWORM_TART_BASE_REFRESH_ALLOW_IPSW_CREATE=0
  export APPLEWORM_TEST_PACKER_RC=1
  set --
  source "$TMP/refresh-functions.sh"
  safe_delete_candidate() { :; }
  run_tart_locked() { printf 'locked %s\n' "$*" >>"$APPLEWORM_TEST_TART_CALLS"; return 0; }
  verify_base() { return 1; }
  create_sipon_candidate "macos-27.0.1-26a434-sipon" "27.0.1" "26A434" "" "" ""
)
rc=$?
set -e
[ "$rc" -eq 1 ] || fail "auto-stage expected rc=1 after packer failure, got $rc"
[ "$(blocker_field rungs_attempted)" = "ipsw-packer" ] \
  || fail "auto-stage rungs_attempted=$(blocker_field rungs_attempted)"
[ "$(blocker_field class)" = "sipon-ipsw-packer-failed" ] \
  || fail "auto-stage must reach Packer after staging, got class=$(blocker_field class)"
grep -q -- "--version 27.0.1 --build 26A434" "$TMP/auto-stage.restore.calls" \
  || fail "auto-stage did not invoke restore-stage with the derived version/build: $(cat "$TMP/auto-stage.restore.calls")"
grep -q -- "ipsw_path=$TMP/auto-stage-ipsw/27.0.1/UniversalMac_27.0.1_26A434_Restore.ipsw" "$TMP/auto-stage.packer.calls" \
  || fail "auto-stage packer did not consume the dynamically staged IPSW"

# --- OPPOSITE EDGE 4: raw rung reachable only when explicitly enabled --------
run_case raw-enabled 1 1 0 ""
[ "$CASE_RC" -eq 1 ] || fail "raw-enabled expected rc=1, got $CASE_RC"
[ "$(blocker_field rungs_attempted)" = "registry,ipsw-raw" ] \
  || fail "raw-enabled rungs_attempted=$(blocker_field rungs_attempted)"
grep -q -- "--from-ipsw" "$TMP/raw-enabled.tart.calls" || fail "raw-enabled must run tart create --from-ipsw"
[ "$(blocker_field class)" = "ipsw-created-guest-agent-verify-failed" ] \
  || fail "raw-enabled class=$(blocker_field class)"

# --- OPPOSITE EDGE 5: no rung available at all keeps the legacy blocker class -
export APPLEWORM_TEST_TART_CALLS="$TMP/no-rung.tart.calls"
: >"$APPLEWORM_TEST_TART_CALLS"
rm -f "$TMP/root/work/tart-base-refresh.blocker.json"
set +e
(
  export PATH="$TMP/bin-nopacker:/usr/bin:/bin:/usr/sbin:/sbin"
  export APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin-nopacker/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks"
  export APPLEWORM_TART_BASE_REFRESH_ALLOW_IPSW_CREATE=0
  set --
  source "$TMP/refresh-functions.sh"
  safe_delete_candidate() { :; }
  run_tart_locked() { return 0; }
  verify_base() { return 0; }
  create_sipon_candidate "macos-27.0-26a5421a-sipon" "27.0" "26A5421a" "$TMP/fake.ipsw" "" ""
)
rc=$?
set -e
[ "$rc" -eq 1 ] || fail "no-rung expected rc=1, got $rc"
[ "$(blocker_field class)" = "no-host-exact-guest-agent-source" ] \
  || fail "no-rung class=$(blocker_field class)"
[ -z "$(blocker_field rungs_attempted)" ] || fail "no-rung must not claim attempted rungs"

# --- STRUCTURAL GUARD: every rung has its own verify-failure branch -----------
# The catch-all misroute above was possible because `ipsw-packer` was added to
# sipon_available_rungs() without a branch in sipon_rung_verify_failure(). Derive
# the rung names from the source instead of hardcoding them, so a future rung
# cannot silently inherit another rung's blocker class and remediation.
rung_names="$(grep -oE 'rungs="[$]rungs [a-z-]+"' "$ROOT/scripts/tart-base-refresh.sh" | sed -E 's/.*[$]rungs //; s/"//' | sort -u)"
[ -n "$rung_names" ] || fail "structural guard could not derive any rung name from sipon_available_rungs()"
verify_branches="$(awk '/^sipon_rung_verify_failure\(\) \{/ { inside=1 } inside && /^\}/ { exit } inside { print }' "$ROOT/scripts/tart-base-refresh.sh")"
[ -n "$verify_branches" ] || fail "structural guard could not read sipon_rung_verify_failure()"
seen_classes=""
for rung in $rung_names; do
  printf '%s\n' "$verify_branches" | grep -qE "^[[:space:]]*$rung\)" \
    || fail "rung '$rung' has no explicit branch in sipon_rung_verify_failure(); it would inherit the catch-all class"
  rung_class="$(printf '%s\n' "$verify_branches" | awk -v r="$rung" '
    $0 ~ "^[[:space:]]*"r"\\)" { inside=1; next }
    inside && /record_sipon_rung_failure/ {
      line=$0
      sub(/.*record_sipon_rung_failure[[:space:]]+"/, "", line)
      sub(/".*/, "", line)
      print line
      exit
    }')"
  [ -n "$rung_class" ] || fail "rung '$rung' branch records no blocker class"
  case " $seen_classes " in
    *" $rung_class "*) fail "rung '$rung' reuses blocker class '$rung_class' already used by another rung" ;;
  esac
  seen_classes="$seen_classes $rung_class"
done

echo "tart base refresh SIP-on ladder tests passed"
