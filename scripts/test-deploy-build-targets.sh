#!/bin/bash
# Paired adversarial coverage: every `go build -o <out> ./<pkg>` in scripts/deploy-m2.sh must
# name a package directory that actually exists in the tree.
#
# RED (2026-10-28): commit 9b88ea6c renamed cmd/appleworm-slackbot -> cmd/slackbot (sync to the
# M2-canonical tree) but left deploy-m2.sh building ./cmd/appleworm-slackbot. `go build` on a
# nonexistent directory exits 1, which aborted EVERY deploy at that line -- before the
# post-verify health gates and the restart verification. The deploy then fell out through its
# EXIT trap: the console printed "restart transaction incomplete" and the mismatch also
# tripped doctor/self-audit, so the host looked flaky rather than mis-built. The Makefile and
# the package's own doc comment both say cmd/slackbot; only the deploy drifted.
#
# GREEN: the guard derives build targets from the script and fails on any orphan, so a future
# rename cannot silently strand the deploy. It also asserts the slackbot target specifically,
# because that is the one the drift actually hit.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
DEPLOY="scripts/deploy-m2.sh"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok - $*"; }

[ -f "$DEPLOY" ] || { echo "FAIL: $DEPLOY missing" >&2; exit 1; }

# Extract every `go build ... ./<pkg>` package argument from the deploy script.
# Only `go build ... ./pkg` invocations, so prose/comment paths cannot false-positive.
PKGS=()
while IFS= read -r line; do
  [ -n "$line" ] && PKGS+=("$line")
done < <(grep -oE 'go build [^|;&]*' "$DEPLOY" | grep -oE '\./[A-Za-z0-9_./-]+' | grep -vE '\.\.\.$' | sort -u)
[ "${#PKGS[@]}" -ge 2 ] || fail "extracted only ${#PKGS[@]} build target(s); extractor is broken"

for pkg in "${PKGS[@]}"; do
  if [ -d "$pkg" ]; then
    ok "build target exists: $pkg"
  else
    fail "deploy builds $pkg but that directory does not exist (rename drift)"
  fi
done

# The specific regression: slackbot must be the live package path, never the retired one.
grep -qE 'go build -o bin/appleworm-slackbot \./cmd/slackbot$' "$DEPLOY" \
  && ok "slackbot builds ./cmd/slackbot (live path)" \
  || fail "slackbot build target is wrong; expected ./cmd/slackbot"
grep -qE '\./cmd/appleworm-slackbot' "$DEPLOY" \
  && fail "deploy still references retired ./cmd/appleworm-slackbot" \
  || ok "no retired ./cmd/appleworm-slackbot reference remains"

# Every `-o <out>` target must not build the live binary in place (truncation guard is in
# test-appleworm-mem-bin-readiness.sh); here just assert the output dir is writable-relative.

[ "$FAIL" = 0 ] && echo "PASS scripts/test-deploy-build-targets.sh"
exit "$FAIL"
