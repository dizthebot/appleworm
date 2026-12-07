#!/bin/bash
set -euo pipefail

REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-runtime-state-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
ROOT="$TMP/root"
RECOVERY="$TMP/recovery"
mkdir -p "$ROOT/data" "$ROOT/memory-snapshot" "$RECOVERY/data" "$RECOVERY/memory-snapshot"

for name in feedback_apple_standing.md feedback_caller_trace.md; do
  printf '%s\n' '---' 'name: fixture feedback' 'type: feedback' '---' 'validated recovery content' > "$RECOVERY/memory-snapshot/$name"
done
printf '%s\n' '# AVHS reachable parser inventory.' $'# boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key' $'boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\twatcher\tflag\tvictim\tresult\twall\tkey' > "$RECOVERY/data/reachable_parsers.tsv"
printf '%s\n' '{"_projected_from":"data/hunt_events.jsonl","entries":[{"token":"known-submission","reason":"fixture"}]}' > "$RECOVERY/data/submitted_surfaces.json"

"$REPO/scripts/runtime-state-preflight.sh" --root "$ROOT" --recovery-dir "$RECOVERY"
for rel in memory-snapshot/feedback_apple_standing.md memory-snapshot/feedback_caller_trace.md data/reachable_parsers.tsv data/submitted_surfaces.json; do
  cmp "$ROOT/$rel" "$RECOVERY/$rel"
done
grep -q $'promoted\tdata/submitted_surfaces.json\t' "$ROOT/data/runtime-state-recovery.tsv"

# Valid runtime state is authoritative and must not be overwritten by a recovery copy.
printf '\nlocal-authoritative-marker\n' >> "$ROOT/memory-snapshot/feedback_apple_standing.md"
"$REPO/scripts/runtime-state-preflight.sh" --root "$ROOT" --recovery-dir "$RECOVERY"
grep -q 'local-authoritative-marker' "$ROOT/memory-snapshot/feedback_apple_standing.md"

# Invalid state may be recovered, but the displaced bytes must remain in a timestamped backup.
printf '%s\n' 'invalid-json' > "$ROOT/data/submitted_surfaces.json"
"$REPO/scripts/runtime-state-preflight.sh" --root "$ROOT" --recovery-dir "$RECOVERY"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["entries"]' "$ROOT/data/submitted_surfaces.json"
find "$ROOT/data/runtime-state-backups" -type f -path '*/data/submitted_surfaces.json' -print -quit | grep -q .

# Missing runtime state without an explicit valid recovery input fails closed.
rm "$ROOT/data/reachable_parsers.tsv" "$RECOVERY/data/reachable_parsers.tsv"
if "$REPO/scripts/runtime-state-preflight.sh" --root "$ROOT" --recovery-dir "$RECOVERY"; then
  echo 'FAIL: missing required runtime state passed without recovery evidence' >&2
  exit 1
fi

echo 'PASS scripts/test-deploy-runtime-state-preflight.sh'
