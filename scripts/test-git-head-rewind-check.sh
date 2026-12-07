#!/bin/zsh
# Paired adversarial test for the deploy HEAD-rewind guard.
#
# Exact failure repro: deploying a checkout whose HEAD is BEHIND the runtime
# host's autonomous commits must REFUSE (rc=4) and name the commits that
# `git reset --mixed` would orphan.
# Opposite edge: a fast-forward deploy, an identical HEAD, an unknown deploy
# commit, and a non-repo path must all still ALLOW (rc=0) so the guard never
# becomes a new deploy blocker.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CHECK="$SCRIPT_DIR/git-head-rewind-check.sh"
[[ -f "$CHECK" ]] || { echo "FAIL: missing $CHECK" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

repo="$tmp/repo"
mkdir -p "$repo"
cd "$repo"
git init -q .
git config user.email appleworm-test@example.com
git config user.name "APPLEWORM Test"
echo base > f.txt && git add f.txt && git commit -qm base
base="$(git rev-parse HEAD)"
echo runtime >> f.txt && git commit -qam "runtime: autonomous overseer commit"
runtime_head="$(git rev-parse HEAD)"

run_check() {
  set +e
  out="$(/bin/sh "$CHECK" "$1" "$2" 2>/dev/null)"
  rc=$?
  set -e
}

# 1. REWIND: deploy head = base, runtime head is one autonomous commit ahead.
run_check "$repo" "$base"
[[ "$rc" == "4" ]] || { echo "FAIL: backward reset must refuse with rc=4, got rc=$rc" >&2; exit 1; }
echo "$out" | grep -q "runtime: autonomous overseer commit" \
  || { echo "FAIL: refusal must name the orphaned commit; got: $out" >&2; exit 1; }
echo "$out" | grep -q "runtime_head=$runtime_head" \
  || { echo "FAIL: refusal must print runtime_head; got: $out" >&2; exit 1; }

# 2. IDENTICAL: nothing to orphan.
run_check "$repo" "$runtime_head"
[[ "$rc" == "0" ]] || { echo "FAIL: identical head must allow, got rc=$rc" >&2; exit 1; }

# 3. FAST-FORWARD: deploy head contains the runtime head.
echo deploy >> f.txt && git commit -qam "deploy: newer commit"
ff_head="$(git rev-parse HEAD)"
git reset -q --hard "$runtime_head"
run_check "$repo" "$ff_head"
[[ "$rc" == "0" ]] || { echo "FAIL: fast-forward must allow, got rc=$rc" >&2; exit 1; }

# 4. UNKNOWN deploy commit: cannot judge containment, must not block.
run_check "$repo" "0000000000000000000000000000000000000000"
[[ "$rc" == "0" ]] || { echo "FAIL: unknown deploy commit must not block, got rc=$rc" >&2; exit 1; }

# 5. Non-repo / missing args: must not block.
run_check "$tmp/does-not-exist" "$base"
[[ "$rc" == "0" ]] || { echo "FAIL: missing repo must not block, got rc=$rc" >&2; exit 1; }
run_check "$repo" ""
[[ "$rc" == "0" ]] || { echo "FAIL: empty deploy head must not block, got rc=$rc" >&2; exit 1; }

echo "ok: git-head-rewind-check refuses backward resets and allows fast-forwards"
