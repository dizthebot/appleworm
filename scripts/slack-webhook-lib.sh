# shellcheck shell=bash
# Single reader for the runtime Slack webhook (config/runtime.yaml submission_staging.slack_webhook).
# Prints the https URL, or nothing when the value is empty/absent/unreadable (sed -n ...p prints only
# on a match, so an empty value never leaks the raw config line as a "URL").
appleworm_slack_webhook_from() {
  local cfg="${1:-}"
  [[ -n "$cfg" && -r "$cfg" ]] || return 0
  grep -m1 -E '^[[:space:]]*slack_webhook:[[:space:]]*"https' "$cfg" 2>/dev/null | sed -nE 's/.*"(https[^"]+)".*/\1/p'
}
