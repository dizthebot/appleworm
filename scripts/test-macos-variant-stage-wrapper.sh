#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts"
cp "$ROOT/scripts/macos-variant-stage.sh" "$TMP/scripts/"

cat > "$TMP/scripts/variant-stage.sh" <<'EOF'
#!/bin/bash
printf 'argc=%s\n' "$#"
printf 'arg=%s\n' "$@"
exit 37
EOF
chmod 600 "$TMP/scripts/variant-stage.sh"

set +e
bash "$TMP/scripts/macos-variant-stage.sh" --limit 3 > "$TMP/output" 2>&1
rc=$?
set -e

test "$rc" -eq 37
grep -qx 'argc=4' "$TMP/output"
grep -qx 'arg=--platform' "$TMP/output"
grep -qx 'arg=macos' "$TMP/output"
grep -qx 'arg=--limit' "$TMP/output"
grep -qx 'arg=3' "$TMP/output"

echo "macos variant stage wrapper tests passed"
