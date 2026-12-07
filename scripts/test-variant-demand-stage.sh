#!/bin/bash
# Smoke-test the shell compatibility wrapper. The demand admission policy is
# covered by cmd/appleworm-mem TestVariantDemandStage*; this script only proves the
# wrapper's readiness gate + existing autostage wiring still reach the Go command.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/scripts" "$TMP/bin"
cp "$ROOT/scripts/variant-demand-stage.sh" "$TMP/scripts/variant-demand-stage.sh"
# The wrapper sources the shared readiness predicate; copy it so the fixture mirrors
# the deployed layout (same convention as dyld-cache-lib.sh in sibling stage tests).
cp "$ROOT/scripts/appleworm-mem-bin-lib.sh" "$TMP/scripts/appleworm-mem-bin-lib.sh"

cat >"$TMP/bin/appleworm-mem" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >"$TMP/calls"
echo "DONE: wrapper-smoke"
EOF
chmod +x "$TMP/bin/appleworm-mem" "$TMP/scripts/variant-demand-stage.sh"

out="$(cd "$TMP" && bash scripts/variant-demand-stage.sh --platform macos)"
[ "$out" = "DONE: wrapper-smoke" ] || {
  echo "FAIL: wrapper output: $out" >&2
  exit 1
}
grep -qx "variant-demand-stage --platform macos" "$TMP/calls" || {
  echo "FAIL: wrapper did not delegate to appleworm-mem variant-demand-stage" >&2
  cat "$TMP/calls" >&2
  exit 1
}

# RED: a POISONED vnode passes -x but the exec SIGKILLs (AMFI). A bare -x gate would exec
# the dead binary; the shared predicate must reject it and the wrapper must exit non-zero.
cat >"$TMP/bin/appleworm-mem" <<'EOF'
#!/bin/bash
kill -9 $$
EOF
chmod +x "$TMP/bin/appleworm-mem"
set +e
out="$(cd "$TMP" && bash scripts/variant-demand-stage.sh --platform macos 2>&1)"
rc=$?
set -e
[ "$rc" -ne 0 ] || { echo "FAIL: wrapper accepted a poisoned vnode (rc=0)" >&2; exit 1; }
case "$out" in
  *unusable*|*missing*) ;;
  *) echo "FAIL: wrapper did not report the unusable binary: $out" >&2; exit 1 ;;
esac

echo "PASS 2/2 scripts/test-variant-demand-stage.sh"
