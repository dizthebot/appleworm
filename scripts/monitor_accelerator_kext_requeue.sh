#!/bin/zsh -l
# Monitor progress of the re-queued accelerator-kext audits.
# Run locally or on the M2 runtime root. Exits 0 if no blockers, non-zero if
# the re-queue is stalled or a regression is detected.
set -euo pipefail

ROOT="${APPLEWORM_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

REQUEUE_MEM="memory-snapshot/project_accelerator_kext_requeue_progress_2026_07_31.md"
POSTMORTEM="memory-snapshot/project_appleworm_overfold_postmortem_2026_07_31.md"
SKILL="skills/hardware-accelerator-kext/SKILL.md"
INTEL="data/intel/apple_research_intel.json"

fail=0

echo "=== APPLEWORM accelerator-kext re-queue monitor ==="
echo "root: $ROOT"
echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo

# 1. Required files exist.
for f in "$REQUEUE_MEM" "$POSTMORTEM" "$SKILL" "$INTEL"; do
  if [[ ! -f "$f" ]]; then
    echo "CRIT: missing $f"
    fail=1
  fi
done

# 2. Intel entries still route to hardware-accelerator-kext.
if command -v python3 >/dev/null 2>&1; then
  missing_skills="$(python3 - "$INTEL" <<'PY'
import json, sys
j = json.load(open(sys.argv[1]))
ids = {
  "26-6-tahoe-kernel-local-privesc-memory-corruption",
  "26-6-ios-ipados-kernel-sandbox-high-impact",
}
for key in ("sources", "cues"):
    for e in j.get(key, []):
        if not isinstance(e, dict):
            continue
        if e.get("id") in ids:
            if "hardware-accelerator-kext" not in e.get("harness_idea", ""):
                print(e["id"])
PY
  )" || true
  if [[ -n "$missing_skills" ]]; then
    echo "CRIT: these intel entries no longer route to hardware-accelerator-kext:"
    echo "$missing_skills"
    fail=1
  fi
fi

# 3. Local rulebook files are not accidentally reverted.
for f in "$SKILL" "skills/known-walls/SKILL.md" "skills/attack-surface-map/SKILL.md"; do
  if grep -q "methodology result, not a surface verdict\|over-folding after an internal audit\|command-buffer lifecycle" "$f" 2>/dev/null; then
    :
  else
    echo "WARN: $f may have lost the over-fold correction"
    fail=1
  fi
done

# 4. Recent evidence of the skill being used.
echo "--- recent memory/skill references ---"
grep -R "hardware-accelerator-kext" memory-snapshot/ 2>/dev/null | tail -5 || echo "(none yet)"

# 5. Health snapshot (best-effort).
echo "--- health summary ---"
if [[ -f data/self_audit_summary.json ]]; then
  python3 scripts/print-self-audit-summary.py "$PWD" 10 || true
else
  echo "(no self_audit_summary.json)"
fi

# 6. Git status if local.
echo "--- git status (source files only) ---"
git status --short -- "$REQUEUE_MEM" "$POSTMORTEM" "$SKILL" "$INTEL" "skills/known-walls/SKILL.md" "skills/attack-surface-map/SKILL.md" "CLAUDE.md" 2>/dev/null || echo "(not a git repo or git unavailable)"

# 7. Frame rotation starvation check.
echo "--- frame rotation check ---"
if [[ -f data/focus.json ]]; then
  focus="$(python3 - <<'PY'
import json
try:
    print(json.load(open("data/focus.json", encoding="utf-8")).get("focus", ""))
except Exception:
    print("")
PY
)"
  echo "current focus: $focus"
  if [[ "$focus" != *"memory-corruption"* ]]; then
    echo "CRIT: focus is not memory-corruption; re-queued accelerator kexts will not get airtime"
    fail=1
  else
    echo "OK: focus is memory-corruption"
  fi
fi
if [[ -f data/self_audit_summary.json ]] && python3 scripts/print-self-audit-summary.py "$PWD" 40 | grep -q "class-coverage memory-corruption category not hunted"; then
  echo "WARN: self-audit summary still reports memory-corruption starvation (stale until next health run)"
fi

# 8. Ledger hygiene check.
echo "--- ledger hygiene check ---"
for f in data/submitted_surfaces.json data/submitted_surfaces_portal_2026_07_10.json internal/huntstrategy/learning/feedback.go; do
  if [[ ! -f "$f" ]]; then
    echo "CRIT: missing ledger $f"
    fail=1
  elif git diff --name-only -- "$f" 2>/dev/null | grep -q .; then
    echo "WARN: ledger $f has unstaged changes; reconcile before deploy or dedup may be offline"
    fail=1
  elif git diff --cached --name-only -- "$f" 2>/dev/null | grep -q .; then
    echo "OK: ledger $f is staged (reconciled, ready to commit)"
  else
    echo "OK: ledger $f is clean"
  fi
done

# 9. Determine if M2 deploy is still pending.
if [[ -f data/APPLEWORM_LOCAL_DISABLED ]]; then
  echo "INFO: local checkout disabled (APPLEWORM_LOCAL_DISABLED present); live progress is on M2"
fi

if [[ "$fail" -eq 0 ]]; then
  echo
  echo "OK: monitor checks passed; awaiting hunter cycles on the re-queued surfaces"
  exit 0
else
  echo
  echo "FAIL: monitor detected blockers"
  exit 1
fi
