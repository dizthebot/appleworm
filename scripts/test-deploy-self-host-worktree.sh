#!/bin/zsh
# Paired adversarial coverage for the self-host worktree deploy path in scripts/deploy-m2.sh.
# RED (2026-10-17): the overseer's model ran scripts/deploy-m2.sh from its owned worktrees ON the runtime host. LOCAL_ROOT was the
# worktree, so `LOCAL_ROOT == REMOTE_ROOT` was false, self-host detection never fired, and the script fell through to SSH against a
# stale LAN IP: 58 recorded "192.0.2.10:22 timed out" failures, so overseer fixes never deployed.
# GREEN: a linked worktree of the runtime checkout, on the runtime host, is a self-host deploy that fast-forwards the runtime
# checkout (runner/overseer-landing.mjs) and never SSHes or copies files. Every look-alike must stay a normal (SSH) deploy.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
DEPLOY="$ROOT/scripts/deploy-m2.sh"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok - $*"; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-selfhost-wt.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
tmp="$(cd "$tmp" && pwd -P)"
export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t

# Pull the two detection functions out of the real script, so the test exercises the shipped text, not a copy.
extract() { awk -v name="$1" '$0 ~ "^"name"\\(\\) \\{" {f=1} f {print} f && /^}/ {exit}' "$DEPLOY"; }
fns="$(extract runtime_host_alias; extract self_host_worktree_of_runtime)"
[[ -n "$fns" ]] && ok "detection functions found in deploy-m2.sh" || { fail "detection functions missing from deploy-m2.sh"; exit 1; }
eval "$fns"

rt="$tmp/runtime"
git init -q -b main "$rt"
mkdir -p "$rt/runner" && echo a > "$rt/runner/a.mjs"
git -C "$rt" add -A && git -C "$rt" commit -q -m base
git -C "$rt" worktree add -q --detach "$rt/.overseer-owned-chain"
git -C "$rt" worktree add -q -b overseer/x "$rt/work/overseer-x"
unrelated="$tmp/unrelated"; git init -q -b main "$unrelated"; echo u > "$unrelated/u"; git -C "$unrelated" add -A; git -C "$unrelated" commit -q -m u
clone="$tmp/clone"; git clone -q "$rt" "$clone"
mkdir -p "$rt/not-a-worktree"; git init -q -b main "$rt/nested-clone"

want() { # want <expected> <label> local_root remote_root local_host remote_host
  local expected="$1" label="$2"; shift 2
  local got; got="$(self_host_worktree_of_runtime "$@")"
  [[ "$got" == "$expected" ]] && ok "$label" || fail "$label: expected $expected got '$got'"
}

want 1 "overseer worktree inside the runtime root, host runtime-host, alias m2-ts" "$rt/.overseer-owned-chain" "$rt" runtime-host m2-ts
want 1 "work/ worktree on a branch" "$rt/work/overseer-x" "$rt" runtime-host m2-ts
want 1 "the stale LAN IP alias still means the runtime host" "$rt/.overseer-owned-chain" "$rt" runtime-host 192.0.2.10
want 1 "loopback alias" "$rt/.overseer-owned-chain" "$rt" runtime-host 127.0.0.1
want 0 "an operator laptop is never the runtime host" "$rt/.overseer-owned-chain" "$rt" laptop m2-ts
want 0 "a non-alias remote is a normal SSH deploy" "$rt/.overseer-owned-chain" "$rt" runtime-host build-box
want 0 "an unrelated repo on the runtime host" "$unrelated" "$rt" runtime-host m2-ts
want 0 "a full clone of the runtime (own object store, not a worktree)" "$clone" "$rt" runtime-host m2-ts
want 0 "a nested clone inside the runtime root" "$rt/nested-clone" "$rt" runtime-host m2-ts
want 0 "the runtime root itself is the LOCAL_ROOT==REMOTE_ROOT branch, not this one" "$rt" "$rt" runtime-host m2-ts
want 0 "a plain directory" "$rt/not-a-worktree" "$rt" runtime-host m2-ts
want 0 "a missing runtime root" "$rt/.overseer-owned-chain" "$tmp/does-not-exist" runtime-host m2-ts

# Static shape of the shipped script: the typed light path runs before file selection and never SSHes or copies files.
first_line() { grep -n "$1" "$DEPLOY" | head -1 | cut -d: -f1; }
light="$(first_line 'Overseer-originated self-host deploys')"
select="$(first_line 'SOURCE_EXCLUDE_RE=')"
[[ -n "$light" && -n "$select" && "$light" -lt "$select" ]] && ok "typed self-host path runs before source file selection" || fail "light path not before file selection (light=$light select=$select)"
block="$(awk '/Overseer-originated self-host deploys/{f=1} /^# Apple research-intel JSON is tracked/{f=0} f' "$DEPLOY")"
if grep -Eq '(^|[^_a-z])ssh |tar -cf|scp |rsync ' <<<"$block"; then fail "the self-host light path must not SSH or copy files"; else ok "light path contains no ssh/tar/scp/rsync"; fi
for code in 'current|cli-rebuilt' 'reload-scheduled' 'refused-\*'; do
  grep -q -- "$code" <<<"$block" && ok "light path handles $code" || fail "light path does not handle $code"
done
grep -q 'APPLEWORM_DEPLOY_DRAIN="${APPLEWORM_DEPLOY_DRAIN:-1}"' <<<"$block" && ok "reload-scheduled reuses the existing graceful drain (APPLEWORM_DEPLOY_DRAIN)" || fail "reload-scheduled must reuse APPLEWORM_DEPLOY_DRAIN"
grep -q 'exit 3' <<<"$block" && ok "a refusal exits non-zero" || fail "a refusal must exit non-zero"
grep -q -- '--record-deployed-head' "$DEPLOY" && ok "deployed head is recorded only after the full flow" || fail "deployed head never recorded"
grep -q 'REMOTE="${APPLEWORM_DEPLOY_REMOTE:-m2-ts}"' "$DEPLOY" && ok "default remote stays the Tailscale alias" || fail "default remote changed"

# Behaviour of the hunter-drain rate limit (operator directive 2026-10-20): a second drain inside the window is
# deferred (exit 0, pending stamp), an old stamp or APPLEWORM_DEPLOY_FORCE_DRAIN=1 proceeds to the drain.
gate="$(awk '/^    reload-scheduled\)/{f=1;next} f && /export APPLEWORM_DEPLOY_DRAIN=/{exit} f' "$DEPLOY")"
[[ -n "$gate" ]] && ok "drain rate-limit block extracted" || fail "drain rate-limit block missing before APPLEWORM_DEPLOY_DRAIN"
drain_root="$tmp/drain-root"; mkdir -p "$drain_root/data/learning"
run_gate() { env "$@" /bin/zsh -c "REMOTE_ROOT='$drain_root'; $gate
echo PROCEED" 2>&1; }
out="$(run_gate)"
[[ "$out" == *PROCEED* && -s "$drain_root/data/learning/self_host_drain_deploy.unix" ]] && ok "first drain proceeds and stamps" || fail "first drain did not proceed/stamp: $out"
out="$(run_gate)"
[[ "$out" == *"SELF_HOST_RESULT=drain-deferred"* && "$out" != *PROCEED* && -s "$drain_root/data/learning/self_host_drain_pending.unix" ]] && ok "second drain inside the window is deferred with a pending stamp" || fail "second drain not deferred: $out"
out="$(run_gate APPLEWORM_DEPLOY_FORCE_DRAIN=1)"
[[ "$out" == *PROCEED* && ! -e "$drain_root/data/learning/self_host_drain_pending.unix" ]] && ok "APPLEWORM_DEPLOY_FORCE_DRAIN=1 overrides and clears the pending stamp" || fail "force drain did not proceed: $out"
print -r -- "$(( $(date +%s) - 20000 ))" > "$drain_root/data/learning/self_host_drain_deploy.unix"
out="$(run_gate)"
[[ "$out" == *PROCEED* ]] && ok "a drain older than the window proceeds" || fail "old stamp did not proceed: $out"

[[ "$FAIL" == 0 ]] && echo "PASS scripts/test-deploy-self-host-worktree.sh" || exit 1
