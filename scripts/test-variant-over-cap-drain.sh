#!/bin/bash
# Regression tests for scripts/variant-over-cap-drain.sh.
#  1. Fair rotation: the drain runs ONE intent per pass; it must pick the row with the fewest attempts, so a
#     repeatedly-failing umbrella row cannot head-of-line block a never-attempted row (live 2026-12-14: the
#     112623/112659 WebKit diff sat at 0 attempts behind the 113897 umbrella row for 3 passes).
#  2. Progress-aware drop: a run that advanced the persistent disasm cache made resumable progress and must
#     not count toward the stall drop; a row is dropped after MAX consecutive no-progress attempts or a hard
#     total cap, never after MAX attempts that each advanced the cache.
set -uo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DRAIN="$HERE/variant-over-cap-drain.sh"
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (want '$2' got '$3')"; fail=1; fi; }

setup() {
  T="$(mktemp -d)"; mkdir -p "$T/root/scripts" "$T/work/cache/disasm/k1"
  cp "$HERE/bounded-command.sh" "$T/root/scripts/"
  cat > "$T/mem" <<'MEM'
#!/bin/bash
# fake appleworm-mem: record the lead, optionally grow the disasm cache, optionally create the artifact.
lead=""; while [ $# -gt 0 ]; do [ "$1" = "-lead" ] && lead="$2"; shift; done
echo "$lead" >> "$FAKE_CALLS"
[ "${FAKE_GROW:-0}" = 1 ] && touch "$FAKE_WORK/cache/disasm/k1/fn-$RANDOM-$RANDOM.txt"
[ -n "${FAKE_CREATE:-}" ] && { mkdir -p "$(dirname "$FAKE_CREATE")"; echo '{}' > "$FAKE_CREATE"; exit 0; }
exit 2
MEM
  chmod +x "$T/mem"
  export APPLEWORM_ROOT="$T/root" APPLEWORM_MEM="$T/mem" FAKE_CALLS="$T/calls" FAKE_WORK="$T/work"
  : > "$T/calls"
}
row() { printf '{"artifact": "%s", "lead": "%s", "kind": "apple-cve-variant-diff", "deadline_seconds": 30, "drain_deadline_seconds": 30%s}\n' "$1" "$2" "${3:-}"; }
field() { python3 -c 'import json,sys; [print(json.loads(l).get(sys.argv[2], "")) for l in open(sys.argv[1]) if json.loads(l).get("lead")==sys.argv[3]]' "$T/work/over-cap-intents.jsonl" "$1" "$2"; }
present() { grep -c "\"lead\": \"$1\"" "$T/work/over-cap-intents.jsonl" 2>/dev/null || true; }

# 1. fair rotation: never-attempted row B runs before row A (attempts=2), even though A is first in the file
setup
{ row "$T/work/leads/a.json" lead-a ', "attempts": 2'; row "$T/work/leads/b.json" lead-b; } > "$T/work/over-cap-intents.jsonl"
FAKE_GROW=1 bash "$DRAIN" "$T/work" >/dev/null 2>&1
check "fewest-attempts row runs first" "lead-b" "$(head -1 "$T/calls")"
rm -rf "$T"

# 2. a failed run that grew the disasm cache is progress: row kept, stalled_attempts reset, not dropped at MAX
setup
row "$T/work/leads/a.json" lead-a ', "attempts": 2' > "$T/work/over-cap-intents.jsonl"
FAKE_GROW=1 bash "$DRAIN" "$T/work" >/dev/null 2>&1
check "progressing row kept at attempts=MAX" "1" "$(present lead-a)"
check "progressing row attempts counted" "3" "$(field attempts lead-a)"
check "progressing row stalled_attempts reset" "0" "$(field stalled_attempts lead-a)"
rm -rf "$T"

# 3. consecutive no-progress failures drop the row at MAX
setup
row "$T/work/leads/a.json" lead-a ', "attempts": 4, "stalled_attempts": 2' > "$T/work/over-cap-intents.jsonl"
bash "$DRAIN" "$T/work" >/dev/null 2>&1
check "stalled row dropped at MAX consecutive no-progress attempts" "0" "$(present lead-a)"
rm -rf "$T"

# 4. hard total cap still drops a row that keeps progressing forever
setup
row "$T/work/leads/a.json" lead-a ', "attempts": 8, "stalled_attempts": 0' > "$T/work/over-cap-intents.jsonl"
FAKE_GROW=1 bash "$DRAIN" "$T/work" >/dev/null 2>&1
check "hard cap drops at 3x MAX total attempts" "0" "$(present lead-a)"
rm -rf "$T"

# 5. a run that produced the artifact retires the row (unchanged behaviour)
setup
row "$T/work/leads/a.json" lead-a > "$T/work/over-cap-intents.jsonl"
FAKE_CREATE="$T/work/leads/a.json" bash "$DRAIN" "$T/work" >/dev/null 2>&1
check "completed artifact retires the row" "0" "$(present lead-a)"
rm -rf "$T"

exit $fail
