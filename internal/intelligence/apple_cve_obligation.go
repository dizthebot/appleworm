package intelligence

import (
	"regexp"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Apple-CVE prescribed-obligation derivation.
//
// A completed miss review must name ONE durable ledger edit that structurally
// closes the miss (AppleCVEPrescribedDurableFix). Before this helper nothing
// DERIVED that obligation: only an operator who hand-added the path/key could
// close a review, so every live row parked at
// in-progress/prescribed-fix-pending with an EMPTY prescribed_ledger_path. The
// Phase-1 gate (exact-field TSV matching + lifecycle gating) was correct but had
// nothing to check; this is the missing producer.
//
// The derivation is structural, not a hardcoded CVE/component list: the ledger's
// own `coverage_key` column is `<component-slug>:<lane>`, so a CVE row resolves
// to the exact key whose slug carries every component token. Candidate ranking
// then prefers the row's derived coverage class, the ledger's NAMED-stage classes
// over the generic importer inventory, and — decisively — the lane whose note
// already cites this CVE. Default-OPEN: an unresolvable component returns
// AppleCVEAppleObligationUnresolved and SURFACES instead of dropping.

// AppleCVEAppleObligationUnresolved is the typed reason a row could not be bound
// to an exact ledger obligation (missing component, no eligible ledger row,
// empty coverage_key). Callers must treat it as "surface", never "satisfied".
const AppleCVEAppleObligationUnresolved = "obligation-unresolved"

// AppleCVEAppleObligationAmbiguous is the typed reason the winning candidate was
// not unique even after lane/class ranking. The first by ledger order is still
// returned so a review is not blocked, but the ambiguity is named so an operator
// can curate rather than trust a coin flip.
const AppleCVEAppleObligationAmbiguous = "obligation-ambiguous"

// appleCVEObligationLedgerRel is the repository-relative ledger the derived
// obligation points at. Kept relative: AppleCVEMissReviewObligationIssue rejects
// absolute or parent-escaping paths as stale-provenance. The ledger itself is
// READ through the learning store (ReachableTargets) so the column order and the
// 14-field schema are not re-implemented here.
const appleCVEObligationLedgerRel = "data/reachable_parsers.tsv"

var appleCVEObligationNonSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

// appleCVEObligationLaneAffinity maps a row's derived coverage class onto the
// ledger `class` values that describe the SAME execution stage. Derived from the
// learning class vocabulary (RenderMaterializationCoverageClass is the constant,
// not a copy), so the mapping can never drift from the vocabulary the coverage
// matrix writes.
var appleCVEObligationLaneAffinity = map[string][]string{
	learning.RenderMaterializationCoverageClass: {learning.RenderMaterializationCoverageClass, "caller-parameter-geometry"},
	"info-leak/aslr":      {"info-leak-persisted-metadata"},
	"memory-safety-codec": {"memory-safety-codec"},
}

// appleCVEObligationClassSpecificity ranks ledger classes by how much a match
// proves. A NAMED execution stage (render/glyph/rasterizer, persisted-metadata
// leak) outranks the generic memory-safety-codec bucket, which outranks the
// registered-parser-facet inventory (which lists every registered importer and
// therefore proves no particular stage). Unknown classes sit between the two.
//
// This is the discriminator that separates coregraphics-path-rasterizer
// (render-materialization) from coregraphics-cgpdf (memory-safety-codec) for the
// identical component "CoreGraphics" — the exact distinction CVE-2026-86950
// turned on, where BOTH rows cite the CVE and only the stage/class differs.
var appleCVEObligationClassSpecificity = map[string]int{
	"render-materialization":       3,
	"info-leak-persisted-metadata": 3,
	"memory-safety-codec":          2,
	"registered-parser-facet":      0,
}

func appleCVEObligationClassScore(class string) int {
	class = strings.TrimSpace(class)
	if s, ok := appleCVEObligationClassSpecificity[class]; ok {
		return s
	}
	return 1
}

// DeriveAppleCVEPrescribedFix resolves a matrix row to the exact ledger
// obligation that would structurally close its miss. Returns an empty fix and a
// typed reason when nothing resolves; a non-empty reason alongside a non-empty
// fix is a warning (ambiguous), not a failure.
func DeriveAppleCVEPrescribedFix(row AppleCVEMatrixRow, repoRoot string) (AppleCVEPrescribedDurableFix, string) {
	component := strings.TrimSpace(row.Component)
	tokens := appleCVEObligationTokens(component)
	if len(tokens) == 0 {
		return AppleCVEPrescribedDurableFix{}, AppleCVEAppleObligationUnresolved
	}
	targets := learning.ReachableTargets()
	if len(targets) == 0 {
		return AppleCVEPrescribedDurableFix{}, AppleCVEAppleObligationUnresolved
	}
	rowLane := AppleCVECoverageLane(row)
	cveID := strings.TrimSpace(row.CVEID)

	pathTokens := appleCVEUpstreamFixPathTokens(row.UpstreamFixFiles)
	bestKey := ""
	bestScore := -1
	matches := 0
	pathAffinityHit := false
	for _, t := range targets {
		key := strings.TrimSpace(t.CoverageKey)
		if key == "" || !appleCVEObligationKeyCarriesComponent(key, tokens) {
			continue
		}
		score := 0
		// A lane whose own note already cites this CVE is the strongest possible
		// structural signal; it must dominate class shape.
		if cveID != "" && appleCVEObligationNoteCites(appleCVEObligationProse(t), cveID) {
			score += 100
		}
		if laneAffinity(rowLane, t.Class) {
			score += 10
		}
		score += appleCVEObligationClassScore(t.Class)
		// The upstream fix's file paths name the fixed subsystem; a lane whose key
		// carries those path tokens outranks any component-token-only match.
		if n := appleCVEObligationCountSlugTokens(key, pathTokens); n > 0 {
			pathAffinityHit = true
			score += 40 * n
		}
		if score > bestScore {
			bestScore, bestKey, matches = score, key, 1
			continue
		}
		if score == bestScore {
			matches++
		}
	}
	if bestKey == "" || (len(pathTokens) > 0 && !pathAffinityHit) {
		// Known upstream subsystem with no matching lane: surface, never guess.
		return AppleCVEPrescribedDurableFix{}, AppleCVEAppleObligationUnresolved
	}
	fix := AppleCVEPrescribedDurableFix{LedgerPath: appleCVEObligationLedgerRel, MatchKey: bestKey}
	// matches counts every candidate tied at bestScore (the winner included).
	if matches > 1 {
		return fix, AppleCVEAppleObligationAmbiguous
	}
	return fix, ""
}

// AppleCVECoverageLane derives the row's coverage class from its STRUCTURED
// fields only (vuln_class, category, impact) via the learning vocabulary matcher,
// so the lane and the coverage matrix agree by construction. Returns "" when
// nothing classifies (caller treats as no affinity, never a guess).
func AppleCVECoverageLane(row AppleCVEMatrixRow) string {
	return learning.AdmissibleCoverageClass(strings.Join([]string{row.VulnClass, row.Category, row.Impact}, " "))
}

func laneAffinity(rowLane, ledgerClass string) bool {
	for _, c := range appleCVEObligationLaneAffinity[rowLane] {
		if c == strings.TrimSpace(ledgerClass) {
			return true
		}
	}
	return false
}

func appleCVEObligationProse(t learning.ReachableTarget) string {
	return strings.Join([]string{t.Boundary, t.Parser, t.Trigger, t.Note}, " ")
}

// appleCVEObligationNoteCites matches a whole CVE id (word-bounded) so a search
// for CVE-2026-8695 does not fire on CVE-2026-86950.
func appleCVEObligationNoteCites(prose, cveID string) bool {
	idx := 0
	for {
		at := strings.Index(prose[idx:], cveID)
		if at < 0 {
			return false
		}
		at += idx
		after := at + len(cveID)
		if after >= len(prose) || !isASCIIDigit(prose[after]) {
			return true
		}
		idx = after
	}
}

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// appleCVEObligationKeyCarriesComponent reports whether EVERY component token
// appears in the coverage_key slug. The key (not the free-text parser/boundary)
// is the join: it is the exact value the obligation stores, so containment on it
// cannot admit a row whose key would then fail the exact-field checker.
func appleCVEObligationKeyCarriesComponent(key string, tokens []string) bool {
	slug := appleCVEObligationSlug(key)
	for _, tok := range tokens {
		if !strings.Contains(slug, tok) {
			return false
		}
	}
	return true
}

func appleCVEObligationSlug(s string) string {
	return strings.Trim(appleCVEObligationNonSlugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// appleCVEObligationTokens splits a component name into slug tokens, dropping
// one-character noise so "Model I/O" -> ["model","io"], "WebKit Canvas" ->
// ["webkit","canvas"].
func appleCVEObligationTokens(s string) []string {
	raw := appleCVEObligationNonSlugRe.Split(strings.ToLower(s), -1)
	out := make([]string, 0, len(raw))
	for _, w := range raw {
		if len(w) > 1 {
			out = append(out, w)
		}
	}
	return out
}

// AppleCVEMissReviewObligationUnresolved reports whether a row that REQUIRES a
// prescribed durable obligation has neither a stored one nor one that can be
// DERIVED from the row's structured fields. Such a row parks at
// in-progress/prescribed-fix-pending indefinitely and — because the false-green
// gate is complete-only — is otherwise INVISIBLE: it is exactly the silent park
// that let the CVE-2026-86950 render lane rot while every row read "handled".
//
// Default-OPEN surfacing: a caller must COUNT this and emit it, never read
// "no reason returned" as "satisfiable". The residual (no ledger coverage_key
// for the component yet) is real state that belongs to the operator, not a
// silent fold.
//
// complete rows are intentionally excluded: the complete-only gate already
// reports their missing/stale obligation, and the fixer's derivation repairs
// them, so counting them here would double-signal.
func AppleCVEMissReviewObligationUnresolved(row AppleCVEMatrixRow, repoRoot string) bool {
	switch strings.ToLower(strings.TrimSpace(row.MissReviewStatus)) {
	case "complete", "not-applicable":
		return false
	}
	if !appleCVEMissReviewRequiresPrescribedFix(row.MissReviewRootCause, row.MissReviewAPPLEWORMChange) {
		return false
	}
	if fix := row.PrescribedDurableFix; fix != nil &&
		strings.TrimSpace(fix.LedgerPath) != "" && strings.TrimSpace(fix.MatchKey) != "" {
		return false
	}
	derived, _ := DeriveAppleCVEPrescribedFix(row, repoRoot)
	return strings.TrimSpace(derived.MatchKey) == ""
}

var appleCVEUpstreamGenericPathTokens = map[string]bool{
	"source": true, "sources": true, "cpp": true, "h": true, "mm": true, "m": true, "swift": true, "c": true, "js": true,
}

// appleCVEUpstreamFixPathTokens derives distinct slug tokens from upstream fix
// file paths (directory names and file stems), minus generic noise.
func appleCVEUpstreamFixPathTokens(files []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range files {
		for _, tok := range appleCVEObligationTokens(f) {
			if appleCVEUpstreamGenericPathTokens[tok] || seen[tok] {
				continue
			}
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

func appleCVEObligationCountSlugTokens(key string, tokens []string) int {
	slug := appleCVEObligationSlug(key)
	n := 0
	for _, tok := range tokens {
		if strings.Contains(slug, tok) {
			n++
		}
	}
	return n
}

// UpstreamFixCommit is a WebKit-style commit as listed by a commit search.
type UpstreamFixCommit struct {
	SHA     string
	Message string
	Files   []string
}

// ResolveUpstreamFixCommit returns the commit whose message cites EXACTLY
// show_bug.cgi?id=<id> (word-bounded). A `<id>@main` canonical link is a commit
// number, not the Bugzilla id, and is rejected.
func ResolveUpstreamFixCommit(bugzillaID string, commits []UpstreamFixCommit) (UpstreamFixCommit, bool) {
	id := strings.TrimSpace(bugzillaID)
	if id == "" {
		return UpstreamFixCommit{}, false
	}
	re := regexp.MustCompile(`show_bug\.cgi\?id=` + regexp.QuoteMeta(id) + `(?:[^0-9@]|$)`)
	for _, c := range commits {
		if re.MatchString(c.Message) {
			return c, true
		}
	}
	return UpstreamFixCommit{}, false
}
