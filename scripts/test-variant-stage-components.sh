#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/data/intel" "$TMP/work/variant-diff/new/26T001__MacOS/components" "$TMP/bin" "$TMP/home"
cp "$ROOT/scripts/variant-stage.sh" "$TMP/scripts/"
cp "$ROOT/scripts/stage-download-headroom-lib.sh" "$TMP/scripts/"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$TMP/scripts/"

cache="$TMP/work/variant-diff/new/26T001__MacOS/dyld_shared_cache_arm64e"
printf 'cache' > "$cache"
cache_sha="$(shasum -a 256 "$cache" | awk '{print $1}')"
printf '{"build":"26T001","cache_sha256":"%s","source":"test"}\n' "$cache_sha" > "$cache.appleworm-provenance.json"

cat > "$TMP/data/intel/macos_variant_targets.json" <<'JSON'
[
  {
    "version": "27.0",
    "build": "26T001",
    "ipsw_url": "https://example.invalid/UniversalMac_27.0_26T001_Restore.ipsw"
  }
]
JSON

cat > "$TMP/bin/curl" <<'EOF'
#!/bin/bash
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      shift
      out="$1"
      ;;
  esac
  shift || true
done
[ -n "$out" ] || exit 2
mkdir -p "$(dirname "$out")"
printf 'ipsw' > "$out"
exit 0
EOF
chmod +x "$TMP/bin/curl"

(
  cd "$TMP"
  PATH="$TMP/bin:$PATH" \
  HOME="$TMP/home" \
  APPLEWORM_MACOS_STAGE_MIN_FREE_GB=1 \
  APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
  bash scripts/variant-stage.sh --platform macos --limit 1
) > "$TMP/output" 2>&1

grep -q "NEEDS_COMPONENTS: 27.0 (26T001) dyld cache exists" "$TMP/output"
grep -q "DONE: staged macos 27.0 (26T001)" "$TMP/output"
! grep -q "already extracted at" "$TMP/output"
test -s "$TMP/home/ipsw-macos/27.0/UniversalMac_27.0_26T001_Restore.ipsw"

mkdir -p \
  "$TMP/work/variant-diff-ipados/new/23F77__iPad16,6/components/usr/libexec" \
  "$TMP/work/variant-kernel-ipados/23F77/23F77__iPhone17,1"
printf 'cache' > "$TMP/work/variant-diff-ipados/new/23F77__iPad16,6/dyld_shared_cache_arm64e"
ipados_cache="$TMP/work/variant-diff-ipados/new/23F77__iPad16,6/dyld_shared_cache_arm64e"
ipados_cache_sha="$(shasum -a 256 "$ipados_cache" | awk '{print $1}')"
printf '{"build":"23F77","cache_sha256":"%s","source":"test"}\n' "$ipados_cache_sha" > "$ipados_cache.appleworm-provenance.json"
printf 'component' > "$TMP/work/variant-diff-ipados/new/23F77__iPad16,6/components/usr/libexec/target"
printf 'wrong-kernel' > "$TMP/work/variant-kernel-ipados/23F77/23F77__iPhone17,1/kernelcache.release.iPhone17,1"

cat > "$TMP/data/intel/ipados_variant_targets.json" <<'JSON'
[
  {
    "version": "26.5",
    "build": "23F77",
    "device": "iPad16,6",
    "ipsw_url": "https://example.invalid/iPad16,6_26.5_23F77_Restore.ipsw"
  }
]
JSON

(
  cd "$TMP"
  PATH="$TMP/bin:$PATH" \
    HOME="$TMP/home" \
    APPLEWORM_IPADOS_STAGE_MIN_FREE_GB=1 \
    APPLEWORM_IPSW_MIN_FREE_RAM_GB=0 \
    bash scripts/variant-stage.sh --platform ipados --limit 1
) > "$TMP/ipados-output" 2>&1

grep -q "NEEDS_KERNELCACHE: ipados 26.5 (23F77) dyld/components already extracted" "$TMP/ipados-output"
grep -q "DONE: staged ipados 26.5 (23F77)" "$TMP/ipados-output"
test -s "$TMP/home/ipsw-ipados/26.5/iPad16,6_26.5_23F77_Restore.ipsw"

echo "variant stage component tests passed"
