#!/bin/bash
# Regression test for the guest-bootstrap `/etc/kcpassword` write.
#
# Defect this pins (work/overseer-source-requests/tart-guest-bootstrap-kcpassword-empty-breaks-autologin.md):
# `sudo_with_password() { printf '%s\n' "$pw" | sudo -S "$@"; }` REPLACES the
# stdin of the command it runs, so `printf <hex> | sudo_with_password xxd -r -`
# fed the password line to xxd and wrote a 0-byte /etc/kcpassword. autoLoginUser
# was set, loginwindow could not complete auto-login, gui/501 never existed, and
# every Aqua-scoped victim (QuickLook/ExtensionKit, LaunchServices GUI) was
# unreachable in the SIP-on base.
#
# The test runs the REAL shipped stanza and the REAL shipped helpers, extracted
# from scripts/tart-guest-bootstrap.sh, against a stub sudo. It is paired: the
# GREEN case proves the shipped bytes write 12 bytes at mode 600, and the RED
# case re-runs the historical one-liner through the SAME harness and proves the
# harness still reports 0 bytes -- i.e. this oracle could have said no.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP="$ROOT/scripts/tart-guest-bootstrap.sh"
TMP="$(mktemp -d /tmp/appleworm-kcpassword-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

[ -f "$BOOTSTRAP" ] || fail "missing $BOOTSTRAP"

# Stub sudo. It emulates the two properties that matter here:
#   -S consumes one line of stdin for the password (this is the whole defect),
#   -n does not touch stdin,
# and it emulates root by dropping the -o/-g ownership flags it cannot honour as
# an unprivileged test user. Size and mode -- the two properties loginwindow
# requires and the two the defect broke -- are still checked for real.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/sudo" <<'SUDO'
#!/bin/bash
while [ $# -gt 0 ]; do
  case "$1" in
    -S) shift; IFS= read -r _appleworm_pw || true ;;
    -n) shift ;;
    -k) exit 0 ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || exit 0
cmd="$1"; shift
if [ "$cmd" = "install" ]; then
  args=()
  while [ $# -gt 0 ]; do
    case "$1" in
      -o|-g) shift 2 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  exec /usr/bin/install "${args[@]}"
fi
exec "$cmd" "$@"
SUDO
chmod +x "$TMP/bin/sudo"

helpers="$(awk '/^sudo_bootstrap_password\(\) \{/,/^\}$/' "$BOOTSTRAP")
$(awk '/^sudo_with_password\(\) \{/,/^\}$/' "$BOOTSTRAP")"
[ -n "$(printf '%s' "$helpers" | tr -d '[:space:]')" ] || fail "could not extract the sudo helpers from $BOOTSTRAP"

stanza="$(awk '/^# --- kcpassword \(auto-login blob\) ---$/,/^# --- end kcpassword ---$/' "$BOOTSTRAP")"
[ -n "$stanza" ] || fail "could not extract the kcpassword stanza from $BOOTSTRAP; the marker comments must stay"

run_case() {
  # $1 = target path, $2 = body to run with the shipped helpers in scope
  local target="$1" body="$2" harness="$TMP/harness.sh"
  {
    printf 'set -Eeuo pipefail\n'
    printf 'admin_password=testpw\n'
    printf 'log() { printf "[bootstrap] %%s\\n" "$*"; }\n'
    printf '%s\n' "$helpers"
    printf '%s\n' "$body"
  } > "$harness"
  PATH="$TMP/bin:$PATH" bash "$harness" >"$TMP/out.txt" 2>&1
}

# --- GREEN: the shipped stanza writes a real 12-byte 0600 blob -----------------
target="$TMP/etc/kcpassword"
mkdir -p "$TMP/etc"
green_body="${stanza//\/etc\/kcpassword/$target}"
if ! run_case "$target" "$green_body"; then
  cat "$TMP/out.txt" >&2
  fail "the shipped kcpassword stanza exited non-zero"
fi
size="$(stat -f %z "$target")"
mode="$(stat -f %Lp "$target")"
[ "$size" = "12" ] || fail "shipped stanza wrote $size bytes, expected 12 (auto-login would never run)"
[ "$mode" = "600" ] || fail "shipped stanza left mode $mode, expected 600 (loginwindow ignores any other mode)"
grep -q 'kcpassword installed size=12' "$TMP/out.txt" || fail "the stanza must log the verified size"

# --- RED: the historical one-liner still fails under this same harness ---------
# Without this the GREEN case proves nothing: a harness that cannot observe the
# defect would pass on the buggy bytes too.
red_target="$TMP/etc/kcpassword-red"
red_body="printf '00000000: 1ced 3f4a bcbc ba2c caca 4e82\\n' | sudo_bootstrap_password xxd -r - $red_target"
run_case "$red_target" "$red_body" || true
red_size="$(stat -f %z "$red_target" 2>/dev/null || echo missing)"
[ "$red_size" != "12" ] || fail "harness cannot observe the defect: the stdin-consuming form produced 12 bytes"

# --- opposite edge: the pre-NOPASSWD call must keep the password path ----------
# sudo_bootstrap_password is the only helper allowed to consume stdin, and it
# must still be the one that installs the sudoers drop-in (that call runs before
# any NOPASSWD rule exists, so `sudo -n` would fail there).
grep -q '^sudo_bootstrap_password sh -c "mkdir -p /etc/sudoers.d;' "$BOOTSTRAP" \
  || fail "the sudoers drop-in must still be installed via sudo_bootstrap_password"
grep -q 'sudo -n "\$@"' "$BOOTSTRAP" \
  || fail "sudo_with_password must be stdin-transparent (sudo -n)"
if grep -n 'sudo_with_password' "$BOOTSTRAP" | grep -q 'mkdir -p /etc/sudoers.d'; then
  fail "the sudoers drop-in must not use the passwordless helper"
fi
# No later call site may reintroduce the stdin-consuming helper.
late_uses="$(grep -c 'sudo_bootstrap_password' "$BOOTSTRAP")"
[ "$late_uses" = "2" ] || fail "sudo_bootstrap_password must appear exactly twice (definition + sudoers install), got $late_uses"

echo "PASS: kcpassword stanza writes 12 bytes 0600, harness detects the stdin defect, bootstrap sudo path intact"
