#!/bin/zsh
set -euo pipefail

ROOT=${0:A:h:h}
TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/appleworm-ipsw-bounded.XXXXXX")
trap 'rm -rf "$TMP_ROOT"' EXIT

mkdir -p "$TMP_ROOT/bin"
cat >"$TMP_ROOT/bin/ipsw" <<'SH'
#!/bin/zsh
print -rl -- "$@" >"$APPLEWORM_ARGV_CAPTURE"
SH
chmod +x "$TMP_ROOT/bin/ipsw"

export APPLEWORM_IPSW_BIN="$TMP_ROOT/bin/ipsw"
export APPLEWORM_ARGV_CAPTURE="$TMP_ROOT/argv"
touch "$TMP_ROOT/cache"

"$ROOT/scripts/ipsw-bounded-disass.sh" "$TMP_ROOT/cache" 0xfffffe0008123456 96
expected=$'dsc\ndisass\n'"$TMP_ROOT/cache"$'\n--vaddr\n0xfffffe0008123456\n--count\n96'
actual=$(<"$APPLEWORM_ARGV_CAPTURE")
[[ "$actual" == "$expected" ]] || {
  print -u2 -- "valid argv mismatch:\n$actual"
  exit 1
}

rm -f "$APPLEWORM_ARGV_CAPTURE"
if "$ROOT/scripts/ipsw-bounded-disass.sh" "$TMP_ROOT/cache" "0xfffffe0008123456 96" 96 2>"$TMP_ROOT/error"; then
  print -u2 -- "quoted address/count tuple unexpectedly accepted"
  exit 1
fi
[[ ! -e "$APPLEWORM_ARGV_CAPTURE" ]] || {
  print -u2 -- "ipsw ran for malformed tuple"
  exit 1
}
grep -q 'address must be one hexadecimal value' "$TMP_ROOT/error"

if "$ROOT/scripts/ipsw-bounded-disass.sh" "$TMP_ROOT/cache" 0xfffffe0008123456 0 2>"$TMP_ROOT/error"; then
  print -u2 -- "zero instruction count unexpectedly accepted"
  exit 1
fi
grep -q 'count must be an integer from 1 through 4096' "$TMP_ROOT/error"

print -- "ipsw-bounded-disass contract tests passed"
