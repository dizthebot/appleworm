#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp/bin" "$tmp/home/ipsw-ios/26.5" "$tmp/home/ipsw-ipados" "$tmp/kernel"
printf 'not a real ipsw\n' > "$tmp/home/ipsw-ios/26.5/iPhone17,1_26.5_23F77_Restore.ipsw"

cat > "$tmp/bin/ipsw" <<'SH'
#!/bin/bash
printf 'unexpected ipsw invocation: %s\n' "$*" >> "$APPLEWORM_TEST_IPSW_CALLED"
exit 42
SH
chmod +x "$tmp/bin/ipsw"
: > "$tmp/ipsw-called.log"

env \
  HOME="$tmp/home" \
  PATH="$tmp/bin:$PATH" \
  APPLEWORM_IPADOS_IPSW_ROOT="$tmp/home/ipsw-ipados" \
  APPLEWORM_IPADOS_KERNEL_ROOT="$tmp/kernel" \
  APPLEWORM_IPADOS_KERNEL_STAGE_MIN_FREE_GB=999999 \
  APPLEWORM_KERNEL_EXTRACT_MIN_FREE_GB=1 \
  APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
  APPLEWORM_KERNEL_REMOTE_EXTRACT=0 \
  APPLEWORM_TEST_IPSW_CALLED="$tmp/ipsw-called.log" \
  bash scripts/variant-kernel-stage.sh --platform ipados > "$tmp/stdout" 2>&1

if [ -s "$tmp/ipsw-called.log" ]; then
  cat "$tmp/ipsw-called.log" >&2
  exit 1
fi

if grep -q 'EXTRACT: ipados 26.5 (23F77).*ipsw-ios' "$tmp/stdout"; then
  cat "$tmp/stdout" >&2
  exit 1
fi

grep -q 'MISSING: ipados 26.5 (23F77) no staged IPSW.' "$tmp/stdout"

cat > "$tmp/bin/ipsw" <<'SH'
#!/bin/bash
printf '%s\n' "$*" >> "$APPLEWORM_TEST_IPSW_CALLED"
out=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--output)
		shift
		out="$1"
		;;
	esac
	shift || true
done
[ -n "$out" ] || exit 2
mkdir -p "$out/23G71__iPad16,6"
printf 'kernel' > "$out/23G71__iPad16,6/kernelcache.release.iPad16,6"
exit 0
SH
cat > "$tmp/bin/file" <<'SH'
#!/bin/bash
printf 'Mach-O 64-bit executable arm64\n'
SH
chmod +x "$tmp/bin/ipsw" "$tmp/bin/file"
mkdir -p "$tmp/home/ipsw-ipados/26.6"
printf 'ipad ipsw\n' > "$tmp/home/ipsw-ipados/26.6/iPad_Pro_M4_26.6_23G71_Restore.ipsw"
: > "$tmp/ipsw-called.log"
env \
	HOME="$tmp/home" \
	PATH="$tmp/bin:$PATH" \
	APPLEWORM_IPADOS_IPSW_ROOT="$tmp/home/ipsw-ipados" \
	APPLEWORM_IPADOS_KERNEL_ROOT="$tmp/kernel" \
	APPLEWORM_IPADOS_KERNEL_STAGE_MIN_FREE_GB=999999 \
	APPLEWORM_KERNEL_EXTRACT_MIN_FREE_GB=1 \
	APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
	APPLEWORM_TEST_IPSW_CALLED="$tmp/ipsw-called.log" \
	bash scripts/variant-kernel-stage.sh --platform ipados > "$tmp/stdout2" 2>&1
grep -q 'iPad_Pro_M4_26.6_23G71_Restore.ipsw' "$tmp/ipsw-called.log"
if grep -q 'iPhone17,1_26.6_23G71_Restore.ipsw' "$tmp/ipsw-called.log"; then
	cat "$tmp/ipsw-called.log" >&2
	exit 1
fi
grep -q 'DONE: staged ipados kernelcache 26.6 (23G71)' "$tmp/stdout2"
