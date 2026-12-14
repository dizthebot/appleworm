#!/bin/zsh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PREFLIGHT="$ROOT/scripts/cynthion-preflight.sh"
TEST_DIR="$(mktemp -d /tmp/appleworm-cynthion-preflight.XXXXXX)"
trap 'rm -rf "$TEST_DIR"' EXIT

write_fake() {
  local name="$1"
  local body="$2"
  {
    print -r -- '#!/bin/zsh'
    print -r -- "$body"
  } > "$TEST_DIR/$name"
  chmod +x "$TEST_DIR/$name"
}

run_preflight() {
  env \
    APPLEWORM_CYNTHION_PY="$TEST_DIR/python" \
    APPLEWORM_CYNTHION_IOREG="$TEST_DIR/ioreg" \
    APPLEWORM_CYNTHION_APOLLO="$TEST_DIR/apollo" \
    APPLEWORM_CYNTHION_PROBE="$TEST_DIR/probe" \
    "$PREFLIGHT" --brief
}

run_preflight_bash() {
  env \
    APPLEWORM_CYNTHION_PY="$TEST_DIR/python" \
    APPLEWORM_CYNTHION_IOREG="$TEST_DIR/ioreg" \
    APPLEWORM_CYNTHION_APOLLO="$TEST_DIR/apollo" \
    APPLEWORM_CYNTHION_PROBE="$TEST_DIR/probe" \
    bash "$PREFLIGHT" --brief
}

write_fake python 'exit 0'
write_fake apollo 'print -r -- "apollo-ready"'
write_fake probe 'print -r -- "supports_moondancer True"; print -r -- "backend_cynthion_ok True"'

write_fake ioreg 'print -r -- "no matching usb device"'
set +e
absent_output="$(run_preflight 2>&1)"
absent_rc=$?
set -e
[[ $absent_rc -eq 1 ]] || { print -u2 -- "expected absent-device rc=1, got $absent_rc: $absent_output"; exit 1; }
[[ "$absent_output" == *"INFRA_FAIL: Cynthion not enumerated"* ]] || { print -u2 -- "missing absent-device classification: $absent_output"; exit 1; }

write_fake ioreg 'print -r -- "Unrelated USB metadata value=615b"'
set +e
collision_output="$(run_preflight 2>&1)"
collision_rc=$?
set -e
[[ $collision_rc -eq 1 ]] || { print -u2 -- "expected incidental PID text to stay absent, got rc=$collision_rc: $collision_output"; exit 1; }

write_fake ioreg 'print -r -- "Facedancer Cynthion Project 1d50:615b 276585df30c460de"'
ready_output="$(run_preflight 2>&1)"
[[ "$ready_output" == *"CYNTHION_READY"* ]] || { print -u2 -- "ready edge failed: $ready_output"; exit 1; }
set +e
bash_ready_output="$(run_preflight_bash 2>&1)"
bash_ready_rc=$?
set -e
[[ $bash_ready_rc -eq 0 ]] || { print -u2 -- "bash caller ready edge rc=$bash_ready_rc: $bash_ready_output"; exit 1; }
[[ "$bash_ready_output" != *"bad substitution"* ]] || { print -u2 -- "bash caller hit shell expansion error: $bash_ready_output"; exit 1; }
[[ "$bash_ready_output" == *"CYNTHION_READY"* ]] || { print -u2 -- "bash caller ready edge failed: $bash_ready_output"; exit 1; }

# Deep configure-path gate (opt-in via APPLEWORM_CYNTHION_DEEP). Liveness is
# ready (ioreg stub above still present), but the control_send configure probe
# decides drivability. This is the false-green guard: a live-but-unconfigurable
# board must NOT report CYNTHION_READY. CONFIGURE_PROBE stub runs via `bash -c`,
# so it uses echo, not the zsh `print` the harness itself uses.
deep_env() {
  env \
    APPLEWORM_CYNTHION_PY="$TEST_DIR/python" \
    APPLEWORM_CYNTHION_IOREG="$TEST_DIR/ioreg" \
    APPLEWORM_CYNTHION_APOLLO="$TEST_DIR/apollo" \
    APPLEWORM_CYNTHION_PROBE="$TEST_DIR/probe" \
    APPLEWORM_CYNTHION_DEEP=1 \
    APPLEWORM_CYNTHION_CONFIGURE_PROBE="$1" \
    "$PREFLIGHT" --brief
}
set +e
deep_fail_output="$(deep_env 'echo PROBE_RESULT:CONTROL_SEND_TIMEOUT; exit 1' 2>&1)"
deep_fail_rc=$?
set -e
[[ $deep_fail_rc -eq 1 ]] || { print -u2 -- "expected deep configure-fail rc=1, got $deep_fail_rc: $deep_fail_output"; exit 1; }
[[ "$deep_fail_output" == *"configure path broken"* ]] || { print -u2 -- "missing deep configure-fail classification: $deep_fail_output"; exit 1; }
[[ "$deep_fail_output" != *"CYNTHION_READY"* ]] || { print -u2 -- "deep configure-fail must NOT report READY (false-green regression): $deep_fail_output"; exit 1; }

deep_ok_output="$(deep_env 'echo PROBE_RESULT:CONFIGURED; exit 0' 2>&1)"
[[ "$deep_ok_output" == *"CYNTHION_READY"* ]] || { print -u2 -- "deep configure-OK ready edge failed: $deep_ok_output"; exit 1; }

write_fake probe 'print -r -- "supports_moondancer False"; print -r -- "backend_cynthion_ok True"'
set +e
api_output="$(run_preflight 2>&1)"
api_rc=$?
set -e
[[ $api_rc -eq 1 ]] || { print -u2 -- "expected missing Moondancer API rc=1, got $api_rc: $api_output"; exit 1; }
write_fake probe 'print -r -- "supports_moondancer True"; print -r -- "backend_cynthion_ok True"'

write_fake apollo 'print -u2 -- "device has no langid"; exit 1'
set +e
apollo_output="$(run_preflight 2>&1)"
apollo_rc=$?
set -e
[[ $apollo_rc -eq 1 ]] || { print -u2 -- "expected Apollo rc=1, got $apollo_rc: $apollo_output"; exit 1; }
[[ "$apollo_output" == *"INFRA_FAIL: apollo info timed out or failed"* ]] || { print -u2 -- "missing Apollo classification: $apollo_output"; exit 1; }

print -- "cynthion preflight contract: PASS"
