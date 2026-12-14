#!/usr/bin/env bash
# The runtime Slack webhook is read in one place (scripts/slack-webhook-lib.sh). An empty or missing
# value must yield "", never the raw config line: live 2026-12-14 the launchers exported the literal
# 'slack_webhook: ""' as the URL, so every alert failed in curl instead of reporting "webhook empty".
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
check() { if [[ "$2" != "$3" ]]; then echo "FAIL: $1: got [$2] want [$3]" >&2; fail=1; fi; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
[[ -f "$ROOT/scripts/slack-webhook-lib.sh" ]] || { echo "FAIL: scripts/slack-webhook-lib.sh missing" >&2; exit 1; }
. "$ROOT/scripts/slack-webhook-lib.sh"
printf 'submission_staging:\n  slack_webhook: ""\n' > "$tmp/empty.yaml"
check "empty value" "$(appleworm_slack_webhook_from "$tmp/empty.yaml")" ""
printf 'submission_staging:\n  slack_webhook: "https://hooks.example.invalid/T0/B0/x"\n' > "$tmp/set.yaml"
check "set value" "$(appleworm_slack_webhook_from "$tmp/set.yaml")" "https://hooks.example.invalid/T0/B0/x"
check "missing file" "$(appleworm_slack_webhook_from "$tmp/nope.yaml")" ""
for f in run-autonomous.sh run-overseer.sh canary-restart.sh; do
  if grep -q "sed -E 's/\.\*\"(https" "$ROOT/scripts/$f"; then echo "FAIL: scripts/$f still parses the webhook itself" >&2; fail=1; fi
done
if grep -qE 'config", "m2\.yaml"' "$ROOT/scripts/self_audit.py"; then echo "FAIL: self_audit.py reads the removed config/m2.yaml for the webhook" >&2; fail=1; fi
[[ $fail -eq 0 ]] && echo "slack webhook lib tests passed"
exit $fail
