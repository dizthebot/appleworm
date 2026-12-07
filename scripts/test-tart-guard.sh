#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
GUARD="$ROOT/scripts/tart-guard.sh"

default_line="$(grep '^LOCKDIR=' "$GUARD")"
grep -q 'APPLEWORM_TART_LOCK_ROOT' "$GUARD" || {
  echo "tart-guard must allow explicit APPLEWORM_TART_LOCK_ROOT" >&2
  exit 1
}
grep -q 'LOCKROOT="/tmp/appleworm-tart-$(id -u)"' "$GUARD" || {
  echo "tart-guard lock must use stable writable per-user temp root" >&2
  exit 1
}
case "$default_line" in
  *'${APPLEWORM_TART_LOCKDIR:-$LOCKROOT/appleworm-tart-store.lock.d}'*) ;;
  *)
    echo "tart-guard lock must share stable verify-vm guard: $default_line" >&2
    exit 1
    ;;
esac
grep -q 'APPLEWORM_TART_LIFECYCLE_LOCK_HELD' "$GUARD" || {
  echo "tart-guard must let verify-vm child commands reuse its held lifecycle lock" >&2
  exit 1
}
if grep -q 'STALE_SECS' "$GUARD"; then
  echo "tart-guard must not steal live long-running lifecycle lock by age" >&2
  exit 1
fi
grep -q 'find_lab_config' "$GUARD" || {
  echo "tart-guard must discover config/lab-resources.yaml when env is absent" >&2
  exit 1
}
case "$default_line" in
  *'${APPLEWORM_TART_LOCKDIR:-'*) ;;
  *)
    echo "tart-guard must preserve APPLEWORM_TART_LOCKDIR precedence" >&2
    exit 1
    ;;
esac

tmp="$(mktemp -d /tmp/appleworm-tart-guard-test.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/home" "$tmp/lock" "$tmp/bin"

cat >"$tmp/bin/appleworm-mem" <<'EOF'
#!/bin/sh
# Append: the guard makes two distinct lab-resources queries (protected bases and the
# verification target), and overwriting would hide whichever ran first.
printf '%s\n' "$*" >> "$APPLEWORM_TEST_MEM_ARGS"
if [ "$1" = "lab-resources" ] &&
   [ "$2" = "-config" ] &&
   [ "$3" = "$APPLEWORM_TEST_EXPECT_CONFIG" ] &&
   [ "$4" = "-protected-tart-bases" ]; then
  printf '%s\n' "macos-26.5.2-25f84-sipon macos-26.5.2-25f84-sipoff"
  exit 0
fi
if [ "$1" = "lab-resources" ] &&
   [ "$2" = "-config" ] &&
   [ "$3" = "$APPLEWORM_TEST_EXPECT_CONFIG" ] &&
   [ "$4" = "-protected-cve-victim-tart-bases" ]; then
  printf '%s\n' "${APPLEWORM_TEST_CVE_VICTIM_BASES:-}"
  exit 0
fi
if [ "$1" = "lab-resources" ] &&
   [ "$2" = "-config" ] &&
   [ "$3" = "$APPLEWORM_TEST_EXPECT_CONFIG" ] &&
   [ "$4" = "-verification-target" ]; then
  # Unpinned: the guard must fall back to the live host, preserving host-exact behaviour.
  printf '%s\n' "$APPLEWORM_TEST_VERIFICATION_TARGET"
  exit 0
fi
echo "unexpected appleworm-mem args: $*" >&2
exit 42
EOF
chmod +x "$tmp/bin/appleworm-mem"

cat >"$tmp/bin/sw_vers" <<'EOF'
#!/bin/sh
case "$1" in
  -productVersion) echo "26.5.2" ;;
  -buildVersion) echo "25F84" ;;
  *) echo "ProductVersion: 26.5.2"; echo "BuildVersion: 25F84" ;;
esac
EOF
chmod +x "$tmp/bin/sw_vers"

cat >"$tmp/bin/tart" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" > "$APPLEWORM_TEST_TART_ARGS"
exit 0
EOF
chmod +x "$tmp/bin/tart"

(
  cd "$ROOT"
  env -i \
    HOME="$tmp/home" \
    PATH="$tmp/bin:/usr/bin:/bin" \
    APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
    APPLEWORM_REAL_TART="$tmp/bin/tart" \
    APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
    APPLEWORM_TEST_MEM_ARGS="$tmp/mem.args" \
    APPLEWORM_TEST_TART_ARGS="$tmp/tart.args" \
    APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
    "$GUARD" clone macos-26.5.2-25f84-sipon appleworm-vm-test
)
grep -q -- "-config $ROOT/config/lab-resources.yaml -protected-tart-bases" "$tmp/mem.args" || {
  echo "tart-guard did not pass fallback lab config to appleworm-mem: $(cat "$tmp/mem.args" 2>/dev/null)" >&2
  exit 1
}
grep -q -- "clone macos-26.5.2-25f84-sipon appleworm-vm-test" "$tmp/tart.args" || {
  echo "tart-guard did not invoke real tart clone after protected-base check" >&2
  exit 1
}

set +e
(
  cd "$ROOT"
  env -i \
    HOME="$tmp/home" \
    PATH="$tmp/bin:/usr/bin:/bin" \
    APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
    APPLEWORM_REAL_TART="$tmp/bin/tart" \
    APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
    APPLEWORM_TEST_MEM_ARGS="$tmp/mem-stale.args" \
    APPLEWORM_TEST_TART_ARGS="$tmp/tart-stale.args" \
    APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
    "$GUARD" create macos-26.5-25f71-sipon --from-ipsw stale.ipsw
) >"$tmp/stale.out" 2>"$tmp/stale.err"
rc=$?
set -e
if [ "$rc" -ne 4 ]; then
  echo "tart-guard should reject stale managed macOS SIP base create, rc=$rc" >&2
  cat "$tmp/stale.err" >&2
  exit 1
fi
grep -q "managed macOS SIP bases must match live host 26.5.2/25F84" "$tmp/stale.err" || {
  echo "stale managed-base rejection missing host-exact detail: $(cat "$tmp/stale.err")" >&2
  exit 1
}
if [ -f "$tmp/tart-stale.args" ]; then
  echo "tart-guard invoked real tart for rejected stale create" >&2
  exit 1
fi

# A protected historical role=cve-victim base is intentionally retained to reproduce
# a vulnerable build. It may be cloned as a source even though it does not match the
# live host; the disposable destination must remain outside the managed-base namespace.
(
  cd "$ROOT"
  env -i \
    HOME="$tmp/home" \
    PATH="$tmp/bin:/usr/bin:/bin" \
    APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
    APPLEWORM_REAL_TART="$tmp/bin/tart" \
    APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
    APPLEWORM_TEST_MEM_ARGS="$tmp/mem-cve-victim.args" \
    APPLEWORM_TEST_TART_ARGS="$tmp/tart-cve-victim.args" \
    APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
    APPLEWORM_TEST_CVE_VICTIM_BASES="macos-26.4-25e246-sipon" \
    "$GUARD" clone macos-26.4-25e246-sipon appleworm-vm-cve-victim-test
)
grep -q -- "-protected-cve-victim-tart-bases" "$tmp/mem-cve-victim.args" || {
  echo "tart-guard did not query the typed CVE-victim base inventory" >&2
  exit 1
}
grep -q -- "clone macos-26.4-25e246-sipon appleworm-vm-cve-victim-test" "$tmp/tart-cve-victim.args" || {
  echo "tart-guard refused a protected historical CVE-victim clone source" >&2
  exit 1
}

# Merely being protected does not grant the historical-source exception.
set +e
(
  cd "$ROOT"
  env -i \
    HOME="$tmp/home" \
    PATH="$tmp/bin:/usr/bin:/bin" \
    APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
    APPLEWORM_REAL_TART="$tmp/bin/tart" \
    APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
    APPLEWORM_TEST_MEM_ARGS="$tmp/mem-stale-source.args" \
    APPLEWORM_TEST_TART_ARGS="$tmp/tart-stale-source.args" \
    APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
    APPLEWORM_TEST_CVE_VICTIM_BASES="macos-26.4-25e246-sipon" \
    "$GUARD" clone macos-26.4-25e246-sipoff appleworm-vm-stale-source-test
) >"$tmp/stale-source.out" 2>"$tmp/stale-source.err"
rc=$?
set -e
if [ "$rc" -ne 4 ]; then
  echo "tart-guard should reject an ordinary stale protected clone source, rc=$rc" >&2
  cat "$tmp/stale-source.err" >&2
  exit 1
fi
if [ -f "$tmp/tart-stale-source.args" ]; then
  echo "tart-guard invoked real tart for an ordinary stale clone source" >&2
  exit 1
fi

# A configured verification target replaces the live host as the accepted build. This is
# what keeps the shipping-release SIP bases usable while the runtime host sits on a
# developer beta staged for variant diffing.
(
  cd "$ROOT"
  env -i \
    HOME="$tmp/home" \
    PATH="$tmp/bin:/usr/bin:/bin" \
    APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
    APPLEWORM_REAL_TART="$tmp/bin/tart" \
    APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
    APPLEWORM_TEST_MEM_ARGS="$tmp/mem-pin.args" \
    APPLEWORM_TEST_TART_ARGS="$tmp/tart-pin.args" \
    APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
    APPLEWORM_TEST_VERIFICATION_TARGET="26.6 25G72" \
    APPLEWORM_PROTECTED_BASES="macos-26.6-25g72-sipon macos-26.6-25g72-sipoff" \
    "$GUARD" clone macos-26.6-25g72-sipon appleworm-vm-pin-test
)
grep -q -- "clone macos-26.6-25g72-sipon appleworm-vm-pin-test" "$tmp/tart-pin.args" || {
  echo "tart-guard refused the pinned verification-target base: $(cat "$tmp/tart-pin.args" 2>/dev/null)" >&2
  exit 1
}

set +e
(
  cd "$ROOT"
  env -i \
    HOME="$tmp/home" \
    PATH="$tmp/bin:/usr/bin:/bin" \
    APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
    APPLEWORM_REAL_TART="$tmp/bin/tart" \
    APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
    APPLEWORM_TEST_MEM_ARGS="$tmp/mem-pin-host.args" \
    APPLEWORM_TEST_TART_ARGS="$tmp/tart-pin-host.args" \
    APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
    APPLEWORM_TEST_VERIFICATION_TARGET="26.6 25G72" \
    APPLEWORM_PROTECTED_BASES="macos-26.6-25g72-sipon macos-26.6-25g72-sipoff" \
    "$GUARD" create macos-26.5.2-25f84-sipon --from-ipsw host.ipsw
) >"$tmp/pin-host.out" 2>"$tmp/pin-host.err"
rc=$?
set -e
if [ "$rc" -ne 4 ]; then
  echo "tart-guard should reject a host-exact base that is not the pinned target, rc=$rc" >&2
  cat "$tmp/pin-host.err" >&2
  exit 1
fi
grep -q "pinned verification target 26.6/25G72" "$tmp/pin-host.err" || {
  echo "pinned rejection missing target detail: $(cat "$tmp/pin-host.err")" >&2
  exit 1
}

# stop on a protected base is allowed only when no live process owns its
# `tart run`: an orphan reparented to launchd must be stoppable, a live owner
# must not be, a hunter whose argv merely mentions "tart run <base>" is not an
# owner, and every other mutating op stays refused.
cat >"$tmp/bin/ps" <<'EOF'
#!/bin/sh
cat "$APPLEWORM_TEST_PS_OUT"
EOF
chmod +x "$tmp/bin/ps"

guard_protected_op() {
  ps_fixture="$1"
  tart_args="$2"
  shift 2
  (
    cd "$ROOT"
    env -i \
      HOME="$tmp/home" \
      PATH="$tmp/bin:/usr/bin:/bin" \
      APPLEWORM_MEM_BIN="$tmp/bin/appleworm-mem" \
      APPLEWORM_REAL_TART="$tmp/bin/tart" \
      APPLEWORM_TART_LOCK_ROOT="$tmp/lock" \
      APPLEWORM_TEST_MEM_ARGS="$tmp/mem-protected-op.args" \
      APPLEWORM_TEST_TART_ARGS="$tart_args" \
      APPLEWORM_TEST_EXPECT_CONFIG="$ROOT/config/lab-resources.yaml" \
      APPLEWORM_TEST_PS_OUT="$ps_fixture" \
      APPLEWORM_TART_BASE_MAINTENANCE="${GUARD_MAINTENANCE:-0}" \
      "$GUARD" "$@"
  )
}

printf '%s\n' \
  "99748 1 /opt/homebrew/Cellar/tart/2.32.1/libexec/tart.app/Contents/MacOS/tart run macos-26.5.2-25f84-sipon --no-graphics" \
  "72472 1 node runner/hunt-orchestrator.mjs" >"$tmp/ps-orphan.txt"
guard_protected_op "$tmp/ps-orphan.txt" "$tmp/tart-stop-orphan.args" stop macos-26.5.2-25f84-sipon 2>"$tmp/stop-orphan.err" || {
  echo "tart-guard refused stop of an unowned protected base: $(cat "$tmp/stop-orphan.err")" >&2
  exit 1
}
grep -qx "stop macos-26.5.2-25f84-sipon" "$tmp/tart-stop-orphan.args" || {
  echo "tart-guard did not forward stop of an unowned protected base" >&2
  exit 1
}

printf '%s\n' \
  "99748 4242 /opt/homebrew/bin/tart run --no-graphics macos-26.5.2-25f84-sipon" \
  "4242 72472 /bin/sh -c verify-vm" >"$tmp/ps-owned.txt"
set +e
guard_protected_op "$tmp/ps-owned.txt" "$tmp/tart-stop-owned.args" stop macos-26.5.2-25f84-sipon 2>/dev/null
rc=$?
set -e
if [ "$rc" -ne 3 ] || [ -e "$tmp/tart-stop-owned.args" ]; then
  echo "tart-guard stopped a protected base with a live owner (rc=$rc)" >&2
  exit 1
fi

printf '%s\n' \
  "5555 4242 node runner/hunt-orchestrator.mjs rule: never tart run macos-26.5.2-25f84-sipon directly" >"$tmp/ps-argv.txt"
guard_protected_op "$tmp/ps-argv.txt" "$tmp/tart-stop-argv.args" stop macos-26.5.2-25f84-sipon 2>/dev/null || {
  echo "tart-guard treated hunter argv text as a tart run owner" >&2
  exit 1
}

set +e
guard_protected_op "$tmp/ps-orphan.txt" "$tmp/tart-delete-orphan.args" delete macos-26.5.2-25f84-sipon 2>/dev/null
rc=$?
set -e
if [ "$rc" -ne 3 ] || [ -e "$tmp/tart-delete-orphan.args" ]; then
  echo "tart-guard allowed delete of an unowned protected base (rc=$rc)" >&2
  exit 1
fi

# A protected base only boots for base maintenance; everything else runs a clone.
set +e
guard_protected_op "$tmp/ps-orphan.txt" "$tmp/tart-run-base.args" run macos-26.5.2-25f84-sipon --no-graphics 2>"$tmp/run-base.err"
rc=$?
set -e
if [ "$rc" -ne 3 ] || [ -e "$tmp/tart-run-base.args" ]; then
  echo "tart-guard let a non-maintenance caller boot a protected base (rc=$rc)" >&2
  exit 1
fi
grep -q "clone it" "$tmp/run-base.err" || {
  echo "tart-guard run refusal does not point at the clone path: $(cat "$tmp/run-base.err")" >&2
  exit 1
}

set +e
guard_protected_op "$tmp/ps-orphan.txt" "$tmp/tart-run-flagfirst.args" run --no-graphics macos-26.5.2-25f84-sipoff 2>/dev/null
rc=$?
set -e
if [ "$rc" -ne 3 ] || [ -e "$tmp/tart-run-flagfirst.args" ]; then
  echo "tart-guard let a protected base boot when flags precede its name (rc=$rc)" >&2
  exit 1
fi

guard_protected_op "$tmp/ps-orphan.txt" "$tmp/tart-run-clone.args" run appleworm-vm-test-4242 --no-graphics 2>/dev/null || {
  echo "tart-guard refused to run a clone" >&2
  exit 1
}
grep -qx "run appleworm-vm-test-4242 --no-graphics" "$tmp/tart-run-clone.args" || {
  echo "tart-guard did not forward a clone run" >&2
  exit 1
}

GUARD_MAINTENANCE=1
guard_protected_op "$tmp/ps-owned.txt" "$tmp/tart-run-maint.args" run macos-26.5.2-25f84-sipon --no-graphics 2>/dev/null || {
  echo "tart-guard refused a base-maintenance boot" >&2
  exit 1
}
guard_protected_op "$tmp/ps-owned.txt" "$tmp/tart-stop-maint.args" stop macos-26.5.2-25f84-sipon 2>/dev/null || {
  echo "tart-guard refused base maintenance stopping the base it booted" >&2
  exit 1
}
set +e
guard_protected_op "$tmp/ps-owned.txt" "$tmp/tart-delete-maint.args" delete macos-26.5.2-25f84-sipon 2>/dev/null
rc=$?
set -e
GUARD_MAINTENANCE=0
if [ "$rc" -ne 3 ] || [ -e "$tmp/tart-delete-maint.args" ]; then
  echo "tart-guard let base maintenance delete a protected base (rc=$rc)" >&2
  exit 1
fi
for maint in tart-base-refresh.sh tart-cve-victim-stage.sh; do
  grep -q "^export APPLEWORM_TART_BASE_MAINTENANCE=1$" "$ROOT/scripts/$maint" || {
    echo "$maint must opt in to booting protected bases" >&2
    exit 1
  }
done

echo "tart-guard lock contract: PASS"
