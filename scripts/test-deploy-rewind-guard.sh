#!/bin/bash
# Paired adversarial coverage for scripts/deploy-rewind-guard.sh.
# RED: a deploy target that lacks runtime-only commits must be refused (the 2026-10-09
# 08:02 deploy silently dropped 8 runtime commits). Opposite edges: fast-forward,
# same-commit redeploy, fresh repo, and explicit override must still pass; a missing
# target object must fail closed. Also asserts deploy-m2.sh runs the guard before tar sync.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
GUARD="$ROOT/scripts/deploy-rewind-guard.sh"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok - $*"; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-rewind-guard.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
g() { git -C "$tmp/rt" -c user.email=t@t -c user.name=t "$@"; }
mkdir "$tmp/rt"; g init -q
echo a > "$tmp/rt/f"; g add f; g commit -q -m base; base="$(g rev-parse HEAD)"
echo b >> "$tmp/rt/f"; g commit -qam runtime-only; runtime="$(g rev-parse HEAD)"
g checkout -q -b op "$base"; echo c > "$tmp/rt/g"; g add g; g commit -q -m operator; operator="$(g rev-parse HEAD)"
g merge -q --no-edit "$runtime"; merged="$(g rev-parse HEAD)"
g checkout -q "$runtime" 2>/dev/null; g update-ref HEAD "$runtime"

set +e
/bin/sh "$GUARD" "$tmp/rt" "$operator" 2>"$tmp/err"; rc=$?
set -e
[ "$rc" = 3 ] && grep -q REWIND_REFUSED "$tmp/err" && grep -q runtime-only "$tmp/err" \
  && ok "diverged target refused and dropped commit listed" || fail "diverged target rc=$rc"
/bin/sh "$GUARD" "$tmp/rt" "$merged" 2>/dev/null && ok "fast-forward target accepted" || fail "fast-forward refused"
/bin/sh "$GUARD" "$tmp/rt" "$runtime" 2>/dev/null && ok "same-commit redeploy accepted" || fail "same-commit refused"
APPLEWORM_DEPLOY_ALLOW_REWIND=1 /bin/sh "$GUARD" "$tmp/rt" "$operator" 2>/dev/null && ok "explicit override accepted" || fail "override refused"
set +e
/bin/sh "$GUARD" "$tmp/rt" 0123456789abcdef0123456789abcdef01234567 2>/dev/null; rc=$?
set -e
[ "$rc" = 4 ] && ok "missing target object fails closed" || fail "missing target rc=$rc"
mkdir "$tmp/fresh"; git -C "$tmp/fresh" init -q
/bin/sh "$GUARD" "$tmp/fresh" "$operator" 2>/dev/null && ok "fresh runtime repo accepted" || fail "fresh repo refused"

DEPLOY="$ROOT/scripts/deploy-m2.sh"
guard_line="$(grep -n 'deploy-rewind-guard.sh"' "$DEPLOY" | head -1 | cut -d: -f1)"
tar_line="$(grep -n 'tar -cf - -T' "$DEPLOY" | head -1 | cut -d: -f1)"
[ -n "$guard_line" ] && [ -n "$tar_line" ] && [ "$guard_line" -lt "$tar_line" ] \
  && ok "deploy-m2.sh runs guard before file sync" || fail "guard not wired before tar sync (guard=$guard_line tar=$tar_line)"
[ "$FAIL" = 0 ] && echo "PASS scripts/test-deploy-rewind-guard.sh" || exit 1
