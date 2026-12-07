#!/bin/bash
# Paired coverage for scripts/deploy-reconcile-runtime.sh and its wiring in deploy-m2.sh.
# RED (2026-10-17): the overseer committed on runtime main during a deploy's hunter drain, the rewind guard then
# refused, and the drained window was wasted twice. Disjoint runtime commits must now merge in; a conflict, tracked
# dirt or the kill switch must still refuse with HEAD untouched and no half-merge left behind.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
RECONCILE="$ROOT/scripts/deploy-reconcile-runtime.sh"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok - $*"; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-reconcile.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
r() { git -C "$tmp/rt" -c user.email=t@t -c user.name=t "$@"; }
l() { git -C "$tmp/op" -c user.email=o@o -c user.name=o "$@"; }
reconcile() { (cd "$tmp/op" && GIT_AUTHOR_NAME=o GIT_AUTHOR_EMAIL=o@o GIT_COMMITTER_NAME=o GIT_COMMITTER_EMAIL=o@o \
  /bin/sh "$RECONCILE" "$tmp/rt"); }

mkdir "$tmp/rt"; r init -q -b main
printf 'a\nb\nc\n' > "$tmp/rt/shared"; r add shared; r commit -q -m base
git clone -q "$tmp/rt" "$tmp/op"
printf 'x\n' > "$tmp/op/op-file"; l add op-file; l commit -q -m operator; operator="$(l rev-parse HEAD)"
printf 'y\n' > "$tmp/rt/rt-file"; r add rt-file; r commit -q -m runtime-only; runtime="$(r rev-parse HEAD)"

out="$(reconcile 2>/dev/null)" && rc=0 || rc=$?
head="$(l rev-parse HEAD)"
[ "$rc" = 0 ] && l merge-base --is-ancestor "$runtime" HEAD && l merge-base --is-ancestor "$operator" HEAD \
  && [ "$out" = "RECONCILED_HEAD=$head" ] && ok "disjoint runtime commit merged; operator commit kept" || fail "disjoint rc=$rc out=$out"

out="$(reconcile 2>/dev/null)" && rc=0 || rc=$?
[ "$rc" = 0 ] && [ "$(l rev-parse HEAD)" = "$head" ] && ok "already-contained runtime is a no-op" || fail "no-op rc=$rc"

printf 'a\nRUNTIME\nc\n' > "$tmp/rt/shared"; r commit -qam runtime-edit
printf 'a\nOPERATOR\nc\n' > "$tmp/op/shared"; l commit -qam operator-edit; before="$(l rev-parse HEAD)"
set +e; reconcile >/dev/null 2>"$tmp/err"; rc=$?; set -e
[ "$rc" = 3 ] && grep -q RECONCILE_CONFLICT "$tmp/err" && [ "$(l rev-parse HEAD)" = "$before" ] \
  && [ ! -e "$tmp/op/.git/MERGE_HEAD" ] && [ -z "$(l status --porcelain)" ] \
  && ok "conflict refused, HEAD unchanged, no half-merge" || fail "conflict rc=$rc"

l reset -q --hard "$before"; echo dirty >> "$tmp/op/op-file"
set +e; reconcile >/dev/null 2>"$tmp/err"; rc=$?; set -e
[ "$rc" = 3 ] && grep -q RECONCILE_REFUSED "$tmp/err" && [ "$(l rev-parse HEAD)" = "$before" ] \
  && ok "tracked dirt refused" || fail "dirty rc=$rc"
l checkout -q -- op-file

set +e; (cd "$tmp/op" && APPLEWORM_DEPLOY_AUTO_RECONCILE=0 /bin/sh "$RECONCILE" "$tmp/rt") >/dev/null 2>"$tmp/err"; rc=$?; set -e
[ "$rc" = 3 ] && grep -q RECONCILE_DISABLED "$tmp/err" && ok "kill switch refuses" || fail "kill switch rc=$rc"

DEPLOY="$ROOT/scripts/deploy-m2.sh"
guard_line="$(grep -n 'deploy-rewind-guard.sh"' "$DEPLOY" | head -1 | cut -d: -f1)"
reconcile_line="$(grep -n 'deploy-reconcile-runtime.sh"' "$DEPLOY" | head -1 | cut -d: -f1)"
tar_line="$(grep -n 'tar -cf - -T' "$DEPLOY" | head -1 | cut -d: -f1)"
[ -n "$reconcile_line" ] && [ "$guard_line" -lt "$reconcile_line" ] && [ "$reconcile_line" -lt "$tar_line" ] \
  && ok "deploy-m2 reconciles after the guard and before tar sync" || fail "deploy-m2 wiring guard=$guard_line reconcile=$reconcile_line tar=$tar_line"

[ "$FAIL" = 0 ] && echo "PASS scripts/test-deploy-reconcile-runtime.sh" || exit 1
