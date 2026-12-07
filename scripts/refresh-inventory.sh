#!/bin/zsh
# refresh-inventory.sh — regenerate the dossier-derived rows of data/reachable_parsers.tsv
# from the <!-- @inventory a|b|c|d|e|f|g|note --> markers in skills/*/SKILL.md.
#
# WHY: the reachable-parser inventory feeds `appleworm-mem hot-targets`, but it was hand-maintained
# and went stale. Component dossiers are the source of truth for their own reachability row;
# this script makes that link automatic so adding/editing a dossier refreshes the inventory.
#
# SAFE / non-destructive: hand-curated rows (whose note does NOT contain "dossier:") are kept
# verbatim. Only the dossier-tagged rows are regenerated. Idempotent — run it any time.
set -e
cd "${0:A:h:h}"                                   # loop repo root (script lives in scripts/)
TSV=data/reachable_parsers.tsv
SENTINEL="# === auto-generated from dossier @inventory markers — refresh-inventory.sh, do not hand-edit below ==="
[ -f "$TSV" ] || { echo "no $TSV" >&2; exit 1; }

tmp=$(mktemp); post=$(mktemp)
# keep header + hand-curated rows anywhere above the first sentinel; drop existing dossier rows
# and the old auto-generated section (from the first sentinel to end). Non-comment rows found
# below the sentinel are collected into $post: miss-review passes append curated lanes at EOF,
# and they must survive regeneration (reachable_parsers EOF-append truncation).
awk -v s="$SENTINEL" -v post="$post" '
  $0==s { skip=1; next }
  skip  { if ($0 !~ /^#/ && $0 != "") print > post; next }
  /dossier:/ { next }
  { print }
' "$TSV" > "$tmp"

rows=$(grep -h -- '@inventory' skills/*/SKILL.md 2>/dev/null \
  | sed -E 's/^.*@inventory[[:space:]]+//; s/[[:space:]]*-->.*$//' \
  | awk -F'|' 'NF==8{printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",$1,$2,$3,$4,$5,$6,$7,$8}' \
  | sort)

# Orphans: post-sentinel rows that are neither regenerated (dossier rows, registered facets)
# nor already present in the new dossier rows are hand-curated; emit them above the sentinel.
print -r -- "$rows" > "$post.rows"
grep -v -e 'dossier:' -e 'registered-parser:auto' "$post" 2>/dev/null | grep -vxF -f "$post.rows" >> "$tmp" || true
rm -f "$post" "$post.rows"
echo "$SENTINEL" >> "$tmp"
print -r -- "$rows" >> "$tmp"

mv "$tmp" "$TSV"
python3 scripts/refresh-registered-parser-inventory.py --root . --output "$TSV"
n_total=$(grep -vc '^#' "$TSV")
n_dossier=$(print -r -- "$rows" | grep -c 'dossier:')
echo "refreshed $TSV: $n_total parser rows ($n_dossier dossier-derived, $((n_total - n_dossier)) hand-curated)"
