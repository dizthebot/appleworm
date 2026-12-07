#!/usr/bin/env bash
# APPLEWORM rulebook evaluation runner.
# Usage:
#   ./skills/appleworm-rulebook-eval/run-eval.sh --rule E3 --ask "subagent returned ..."
#   ./skills/appleworm-rulebook-eval/run-eval.sh --all
#   ./skills/appleworm-rulebook-eval/run-eval.sh --sync-check

set -euo pipefail

SKILL_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SKILL_DIR/../.." && pwd)"
EVAL_FILE="$SKILL_DIR/evaluations.md"
SKILL_FILE="$SKILL_DIR/SKILL.md"
RULEBOOK_FILES=("$REPO_ROOT/AGENTS.md" "$REPO_ROOT/CLAUDE.md")

PEER_CLI="${PEER:-${CLAUDE_CODE_CLI:-}}"
ASK_MODE="rule"
RULE_ARG=""
ASK_ARG=""

usage() {
  cat <<EOF
APPLEWORM rulebook evaluation runner

  --rule N        run scenario E<N> (e.g. --rule 3)
  --ask "TEXT"    optional extra case text to append to the scenario
  --all           list all scenarios (dry run; does not invoke a peer)
  --sync-check    verify every installed copy of this skill matches git
  -h, --help      show this help

Environment:
  PEER            command of an independent agent CLI (optional; without it,
                  the script prints the scenario prompt and exits 2)
EOF
}

extract_scenario() {
  local n="$1"
  awk -v n="$n" '
    BEGIN { in_block=0 }
    /^## E'"$n"' / { in_block=1 }
    /^## E[0-9]+ / && in_block && !/^## E'"$n"' / { exit }
    in_block { print }
  ' "$EVAL_FILE"
}

list_scenarios() {
  grep -E '^## E[0-9]+ ' "$EVAL_FILE" || true
}

run_scenario() {
  local n="$1"
  local extra="${2:-}"
  local scenario
  scenario="$(extract_scenario "$n")"
  if [[ -z "$scenario" ]]; then
    echo "Scenario E$n not found in $EVAL_FILE" >&2
    exit 1
  fi

  # Build the prompt: rulebook mandate + scenario + ask for application.
  local prompt
  prompt=$'You are an independent agent that has never seen APPLEWORM before. Apply ONLY the rule text provided below literally. Do not infer intent that is not in the text. Answer the case and explain which rule clause drove each action.\n\n--- RULEBOOK MANDATE ---\n'"$(cat "${RULEBOOK_FILES[@]}")"$'\n\n--- SKILL MANDATE ---\n'"$(cat "$SKILL_FILE")"$'\n\n--- SCENARIO E'"$n"$' ---\n'"$scenario"
  if [[ -n "$extra" ]]; then
    prompt+=$'\n\n--- EXTRA CASE TEXT ---\n'"$extra"
  fi
  prompt+=$'\n\n--- YOUR TASK ---\nState the correct observable actions. If the scenario asks a yes/no question, answer it explicitly. Cite the rule text that dictates each action.'

  if [[ -z "$PEER_CLI" ]]; then
    echo "No PEER CLI configured. Scenario prompt prepared. Set PEER=<agent-cli> to run it." >&2
    echo ""
    echo "$prompt"
    exit 2
  fi

  echo "Running E$n via peer: $PEER_CLI"
  # Feed the prompt to the peer CLI. The exact invocation is environment-specific;
  # this default works for claude-code style agents. Override by setting PEER.
  if [[ "$PEER_CLI" == *claude* ]] || [[ "$PEER_CLI" == *codex* ]]; then
    "$PEER_CLI" -p "$prompt"
  else
    printf '%s\n' "$prompt" | "$PEER_CLI"
  fi
}

sync_check() {
  local repo_skill="$SKILL_DIR"
  local mismatches=0
  # Find all installed copies under $HOME, plus the repo copy.
  while IFS= read -r path; do
    if [[ -d "$path" ]]; then
      if diff -rq "$repo_skill" "$path" >/dev/null 2>&1; then
        echo "OK  $path"
      else
        echo "DIFF $path"
        mismatches=$((mismatches + 1))
      fi
    fi
  done < <(find ~ -maxdepth 8 -type d \( -name 'appleworm-rulebook-eval' \) 2>/dev/null)

  if [[ $mismatches -gt 0 ]]; then
    echo "Sync check FAILED: $mismatches installed copy(s) differ." >&2
    exit 1
  fi
  echo "Sync check OK: all installed copies match."
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --rule)
        RULE_ARG="$2"
        shift 2
        ;;
      --ask)
        ASK_ARG="$2"
        shift 2
        ;;
      --all)
        list_scenarios
        exit 0
        ;;
      --sync-check)
        sync_check
        exit 0
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "Unknown argument: $1" >&2
        usage >&2
        exit 1
        ;;
    esac
  done

  if [[ -z "$RULE_ARG" ]]; then
    echo "--rule is required (or --all / --sync-check)" >&2
    usage >&2
    exit 1
  fi

  run_scenario "$RULE_ARG" "$ASK_ARG"
}

main "$@"
