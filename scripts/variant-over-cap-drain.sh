#!/bin/bash
# Drain over-cap variant-diff intents handed off by runner/hunt-orchestrator.mjs.
#
# The in-cycle direct-yield wrapper caps a run at 45m. A multi-tranche umbrella
# diff (e.g. the 7-image WebKit 26.5 set, deadline_seconds=8100) can never
# finish in-cycle, so the runner fails fast and appends one row per shared
# artifact to <workdir>/over-cap-intents.jsonl. This drain runs out-of-cycle
# (from scripts/variant-refresh.sh) and executes the SAME typed executor once
# per artifact with a deadline of at least the intent's deadline_seconds.
# Run only one intent per refresh pass so the parent still has time to diff
# staged pairs; multiple long intents consumed its entire four-hour deadline.
# Rows whose artifact now exists are retired. A failed run that grew the persistent
# disasm cache (<workdir>/cache/disasm) made resumable progress, so it resets the row's
# stalled_attempts; a row is dropped (with a log line) after
# APPLEWORM_VARIANT_OVER_CAP_MAX_ATTEMPTS consecutive no-progress attempts, or after
# APPLEWORM_VARIANT_OVER_CAP_HARD_MAX_ATTEMPTS total attempts (default 3x MAX).
# Rows are picked fewest-attempts first so one long umbrella row cannot
# head-of-line block a never-attempted row across passes.
set -uo pipefail

ROOT="${APPLEWORM_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
WORKDIR="${1:-$ROOT/work/variant-diff}"
MEM="${APPLEWORM_MEM:-$ROOT/bin/appleworm-mem}"
INTENTS="$WORKDIR/over-cap-intents.jsonl"
GRACE="${APPLEWORM_VARIANT_OVER_CAP_GRACE_SECONDS:-600}"
MAX_ATTEMPTS="${APPLEWORM_VARIANT_OVER_CAP_MAX_ATTEMPTS:-3}"
HARD_MAX_ATTEMPTS="${APPLEWORM_VARIANT_OVER_CAP_HARD_MAX_ATTEMPTS:-$(( MAX_ATTEMPTS * 3 ))}"
DISASM_CACHE="$WORKDIR/cache/disasm"
disasm_cache_entries() { find "$DISASM_CACHE" -type f 2>/dev/null | wc -l | tr -d ' '; }
log() { echo "[$(date '+%Y-%m-%dT%H:%M:%S')] over-cap-drain: $*"; }

[ -s "$INTENTS" ] || { log "no intents at $INTENTS"; exit 0; }

# Retire rows whose artifact now exists and drop rows at MAX_ATTEMPTS. Must be
# called after EVERY row's attempt, not only once at the very end: the outer
# variant-refresh wrapper deadline can kill this whole script between rows at
# any point, and a row that just reached MAX_ATTEMPTS must be dropped by the
# attempt that pushed it there or it is re-emitted and re-attempted forever,
# never actually retiring (observed: macos over-cap backlog wedged the entire
# 4h macos-variant-refresh budget for 5+ consecutive cycles because this drop
# never ran before the deadline fired).
retire_and_drop() {
  python3 - "$INTENTS" "$ROOT" "$MAX_ATTEMPTS" "$HARD_MAX_ATTEMPTS" <<'PY'
import json, os, sys
path, root, max_attempts, hard_max = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
keep, retired, dropped = [], 0, 0
for line in open(path):
    try:
        r = json.loads(line)
    except Exception:
        continue
    art = str(r.get("artifact", ""))
    full = art if os.path.isabs(art) else os.path.join(root, art)
    if art and os.path.exists(full):
        retired += 1
        continue
    attempts, stalled = int(r.get("attempts") or 0), int(r.get("stalled_attempts") or 0)
    if stalled >= max_attempts or attempts >= hard_max:
        dropped += 1
        why = "no-progress" if stalled >= max_attempts else "hard-cap"
        print(f"over-cap-drain: DROP reason={why} attempts={attempts} stalled_attempts={stalled} artifact={art} lead={r.get('lead')}", file=sys.stderr)
        continue
    keep.append(r)
tmp = path + ".tmp"
with open(tmp, "w") as f:
    for r in keep:
        f.write(json.dumps(r) + "\n")
os.replace(tmp, path)
print(f"over-cap-drain: retired={retired} kept={len(keep)} dropped={dropped}")
PY
}

# Emit runnable rows: allowlisted kind, safe lead token, artifact still absent.
rows="$(python3 - "$INTENTS" "$ROOT" <<'PY'
import json, os, re, sys
path, root = sys.argv[1], sys.argv[2]
seen, out = set(), []
for line in open(path):
    try:
        r = json.loads(line)
    except Exception:
        continue
    art, lead, kind = str(r.get("artifact", "")), str(r.get("lead", "")), str(r.get("kind", ""))
    if kind != "apple-cve-variant-diff" or not re.fullmatch(r"[A-Za-z0-9._:-]+", lead) or not art or art in seen:
        continue
    seen.add(art)
    full = art if os.path.isabs(art) else os.path.join(root, art)
    if os.path.exists(full):
        continue
    out.append((int(r.get("attempts") or 0), int(r.get("drain_deadline_seconds") or r.get("deadline_seconds") or 0), lead, kind, art))
# Fewest attempts first, then shortest deadline: only ONE intent runs per pass, so
# a repeatedly-failing umbrella row must not head-of-line block a never-attempted
# row, and one 8100s row must not block shorter rows when the pass is cut short.
for _attempts, deadline, lead, kind, art in sorted(out, key=lambda t: (t[0], t[1])):
    print("\t".join([lead, kind, str(deadline), art]))
PY
)"

ran=0
if [ -n "$rows" ]; then
  while IFS=$'\t' read -r lead kind deadline art; do
    [ -n "$lead" ] || continue
    outer=$(( deadline + GRACE ))
    log "RUN lead=$lead kind=$kind deadline_seconds=$deadline outer_seconds=$outer artifact=$art"
    ran=$((ran+1))
    # Count the attempt BEFORE launching: a run killed mid-drain (deploy bootout,
    # reboot, wrapper deadline) never reaches the rewrite below, so a post-run
    # bump would leave attempts unset and the max-attempts DROP would never fire.
    python3 - "$INTENTS" "$art" <<'PY'
import json, os, sys, time
path, art = sys.argv[1], sys.argv[2]
rows = []
for line in open(path):
    try:
        r = json.loads(line)
    except Exception:
        continue
    if str(r.get("artifact", "")) == art:
        r["attempts"] = int(r.get("attempts") or 0) + 1
        # Counted as stalled until the run proves progress (below), so a run killed
        # mid-drain is conservatively a no-progress attempt.
        r["stalled_attempts"] = int(r.get("stalled_attempts") or 0) + 1
        r["last_started_unix"] = int(time.time())
    rows.append(r)
tmp = path + ".tmp"
with open(tmp, "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
os.replace(tmp, path)
PY
    cache_before="$(disasm_cache_entries)"
    if "$ROOT/scripts/bounded-command.sh" --deadline "$outer" -- "$MEM" yield-plan execute -kind "$kind" -lead "$lead" -deadline-seconds "$deadline" -json; then
      log "DONE lead=$lead artifact=$art"
    else
      log "FAIL rc=$? lead=$lead artifact=$art"
    fi
    cache_after="$(disasm_cache_entries)"
    if [ "${cache_after:-0}" -gt "${cache_before:-0}" ]; then
      # The persistent disasm cache grew: the next attempt resumes from it, so this
      # attempt is progress, not a stall.
      log "PROGRESS lead=$lead disasm_cache_entries=$cache_before->$cache_after"
      python3 - "$INTENTS" "$art" <<'PY'
import json, os, sys
path, art = sys.argv[1], sys.argv[2]
rows = []
for line in open(path):
    try:
        r = json.loads(line)
    except Exception:
        continue
    if str(r.get("artifact", "")) == art:
        r["stalled_attempts"] = 0
    rows.append(r)
tmp = path + ".tmp"
with open(tmp, "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
os.replace(tmp, path)
PY
    fi
    retire_and_drop
    break
  done <<< "$rows"
fi

retire_and_drop
log "ran=$ran"
exit 0
