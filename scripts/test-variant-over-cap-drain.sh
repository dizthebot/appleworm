#!/bin/bash
# Paired coverage for scripts/variant-over-cap-drain.sh: one executor run per
# shared artifact, allowlisted kind + safe lead only, retire rows whose artifact
# appeared, drop rows past the attempt cap, keep failing rows below it.
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/scripts" "$T/bin" "$T/wd"
cp "$ROOT/scripts/bounded-command.sh" "$T/scripts/"
cat > "$T/bin/mem" <<'EOF'
#!/bin/bash
echo "$*" >> "$APPLEWORM_ROOT/calls.txt"
lead=""; prev=""; for a in "$@"; do [ "$prev" = "-lead" ] && lead="$a"; prev="$a"; done
if [ "$lead" = "good" ]; then mkdir -p "$APPLEWORM_ROOT/wd/leads"; echo '{}' > "$APPLEWORM_ROOT/wd/leads/a.json"; exit 0; fi
exit 1
EOF
chmod +x "$T/bin/mem"
cat > "$T/wd/over-cap-intents.jsonl" <<'EOF'
{"artifact":"wd/leads/a.json","lead":"good","kind":"apple-cve-variant-diff","deadline_seconds":8100}
{"artifact":"wd/leads/a.json","lead":"sib","kind":"apple-cve-variant-diff","deadline_seconds":8100}
{"artifact":"wd/leads/b.json","lead":"bad;rm","kind":"apple-cve-variant-diff","deadline_seconds":1}
{"artifact":"wd/leads/c.json","lead":"other","kind":"package-repair","deadline_seconds":1}
{"artifact":"wd/leads/d.json","lead":"fails","kind":"apple-cve-variant-diff","deadline_seconds":1,"attempts":2}
{"artifact":"wd/leads/e.json","lead":"retry","kind":"apple-cve-variant-diff","deadline_seconds":1}
{"artifact":"wd/leads/f.json","lead":"repeat","kind":"apple-cve-variant-diff","deadline_seconds":2700,"drain_deadline_seconds":5400,"repeat_timeout":true}
EOF
APPLEWORM_ROOT="$T" APPLEWORM_MEM="$T/bin/mem" bash "$ROOT/scripts/variant-over-cap-drain.sh" "$T/wd" >/dev/null 2>&1

fail() { echo "FAIL: $*" >&2; exit 1; }
[ "$(wc -l < "$T/calls.txt" | tr -d ' ')" = 1 ] || fail "one drain pass must run at most one executor before refresh resumes"
grep -q '"fails"' "$T/wd/over-cap-intents.jsonl" && fail "row reaching attempt cap must be dropped after its pass"
for _ in 1 2 3 4 5 6 7 8; do
  APPLEWORM_ROOT="$T" APPLEWORM_MEM="$T/bin/mem" bash "$ROOT/scripts/variant-over-cap-drain.sh" "$T/wd" >/dev/null 2>&1
done
calls="$(cat "$T/calls.txt")"
[ "$(grep -c -- '-lead good' <<< "$calls")" = 1 ] || fail "shared artifact must run exactly once"
grep -q -- '-lead sib' <<< "$calls" && fail "sibling with same artifact must not run"
grep -q 'bad;rm' <<< "$calls" && fail "unsafe lead token must not run"
grep -q -- '-lead other' <<< "$calls" && fail "non-allowlisted kind must not run"
grep -q -- '-lead fails' <<< "$calls" || fail "pending row must run"
grep -q -- '-kind apple-cve-variant-diff -lead good -deadline-seconds 8100 -json' <<< "$calls" || fail "must call typed executor with the intent deadline"
grep -q -- '-lead repeat -deadline-seconds 5400 -json' <<< "$calls" || fail "repeat-timeout row must pass the widened drain deadline"
rem="$(cat "$T/wd/over-cap-intents.jsonl")"
grep -q '"good"\|"sib"' <<< "$rem" && fail "rows whose artifact exists must be retired"
grep -q '"fails"' <<< "$rem" && fail "row at attempt cap must be dropped"

# Ordering: shortest deadline first (the 5400s repeat row before the 8100s good row).
first_long="$(grep -n -- '-lead good' <<< "$calls" | head -1 | cut -d: -f1)"
first_short="$(grep -n -- '-lead repeat' <<< "$calls" | head -1 | cut -d: -f1)"
[ "$first_short" -lt "$first_long" ] || fail "shorter-deadline row must run before the 8100s row"

# Killed mid-drain: the executor is SIGKILLed with its parent, the rewrite never
# runs, and the row must still carry attempts=1 + last_started_unix.
mkdir -p "$T/k/wd"
cp -R "$T/scripts" "$T/k/"
cat > "$T/k/mem" <<'EOF'
#!/bin/bash
kill -KILL "$PPID_DRAIN" 2>/dev/null
sleep 5
EOF
chmod +x "$T/k/mem"
echo '{"artifact":"wd/leads/k.json","lead":"killed","kind":"apple-cve-variant-diff","deadline_seconds":30}' > "$T/k/wd/over-cap-intents.jsonl"
( export APPLEWORM_ROOT="$T/k" APPLEWORM_MEM="$T/k/mem"; bash -c 'export PPID_DRAIN=$$; exec bash "$0" "$1"' "$ROOT/scripts/variant-over-cap-drain.sh" "$T/k/wd" ) >/dev/null 2>&1 || true
grep -q '"lead": "killed".*"attempts": 1.*"last_started_unix"' "$T/k/wd/over-cap-intents.jsonl" || fail "killed drain must leave attempts=1 on the row: $(cat "$T/k/wd/over-cap-intents.jsonl")"

# Opposite edge: empty/missing intents file is a no-op success.
rm -f "$T/calls.txt"
APPLEWORM_ROOT="$T" APPLEWORM_MEM="$T/bin/mem" bash "$ROOT/scripts/variant-over-cap-drain.sh" "$T/nowhere" >/dev/null 2>&1 || fail "missing intents must exit 0"
[ ! -e "$T/calls.txt" ] || fail "missing intents must not run the executor"
# Placement: variant-refresh.sh must drain demanded over-cap intents BEFORE the
# per-pair loop (and the materialization sweep). A tail-position drain is starved
# by the 4h autostage wrapper timeout (exit 124) and never executes.
R="$ROOT/scripts/variant-refresh.sh"
drain_ln="$(grep -n '"\$OVER_CAP_DRAIN" "\$WORKDIR"' "$R" | head -1 | cut -d: -f1)"
loop_ln="$(grep -n '^for ((i=0; i<\${#TARGET_LINES\[@\]}-1; i++)); do' "$R" | head -1 | cut -d: -f1)"
sweep_ln="$(grep -n '^run_materialization_sweep$' "$R" | head -1 | cut -d: -f1)"
ram_ln="$(grep -n '^log "RAM headroom OK' "$R" | head -1 | cut -d: -f1)"
[ -n "$drain_ln" ] && [ -n "$loop_ln" ] && [ -n "$sweep_ln" ] && [ -n "$ram_ln" ] || fail "could not locate refresh anchors"
[ "$(grep -c '"\$OVER_CAP_DRAIN" "\$WORKDIR"' "$R")" = 1 ] || fail "refresh must invoke the drain exactly once"
[ "$drain_ln" -gt "$ram_ln" ] || fail "drain must run after RAM headroom gate"
[ "$drain_ln" -lt "$sweep_ln" ] || fail "drain must run before materialization sweep"
[ "$drain_ln" -lt "$loop_ln" ] || fail "drain must run before the per-pair loop"
echo "ok - variant-over-cap-drain"
