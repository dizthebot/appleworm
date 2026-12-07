package learning

import (
	"fmt"
	"strings"
)

// StandingProtectionMatch names the EXACT curated ledger row that suppressed an attempt.
//
// Why this exists: the standing-protection gates (IsSubmittedSurface / IsSuppressedLead) are
// correct and must keep biting, but they answered a bare boolean. A hunter whose Gate-0 artifact
// refused to bank saw only `finding_banked=false` and had to reverse-engineer the gate — on
// 2026-09-04 that cost a full cycle plus two `go test -overlay` probes plus an overseer source
// request to discover that a bare legacy `coresymbolication` token was the blocker
// (work/overseer-source-requests/2026-09-04-submitted-surface-token-coresymbolication-too-broad.md).
//
// Thirty MORE unscoped whole-surface tokens with the same 2026-08-21 placeholder reason are still
// in data/submitted_surfaces.json, so that cycle-burn was scheduled to recur thirty times. Naming
// the blocking row turns each recurrence into a one-command diagnosis.
//
// This type carries attribution ONLY. It changes no suppression decision; SubmittedSurfaceMatch
// and SuppressedLeadMatch are the single implementation the boolean gates now delegate to, so
// attribution can never drift away from the decision it explains.
type StandingProtectionMatch struct {
	// Gate is the typed gate that fired: "submitted-surface" (crash/flag) or "suppressed-lead" (leak).
	Gate string
	// Ledger is the curated file that carried the matching row.
	Ledger string
	// Token is the matched needle, or "" for a structured-identity / note-self-admission match.
	Token string
	// Rule is the typed match mechanism, never prose:
	// structured-identity | surface-token | strategy-token | token-sequence | substring | note-self-admission.
	Rule string
	// Reason and Ticket are copied verbatim from the curated row.
	Reason string
	Ticket string
	// Scoped reports whether the row is precise enough to be legitimate standing protection.
	// False marks the blanket class: a bare single-token whole-surface needle carrying neither a
	// ticket nor any structured discriminator, which suppresses every future finding on that
	// surface regardless of leaf, primitive, or CVE.
	Scoped bool
	// SubsumedBy lists the PRECISE, ticketed needles already present in the curated ledgers whose
	// token sequence contains this blanket token. It is populated only for unscoped rows.
	//
	// A non-empty SubsumedBy is the strongest available evidence that the block is a FALSE
	// positive: the primitive actually sent to Apple is already protected by its own precise row,
	// so the bare token adds no protection and only blocks structurally distinct future findings.
	// Derived from the ledgers at match time, never hardcoded.
	SubsumedBy []string
}

// String renders a one-line, operator-readable attribution naming the exact row to re-scope.
func (m StandingProtectionMatch) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "gate=%s ledger=%s rule=%s", m.Gate, m.Ledger, m.Rule)
	if m.Token != "" {
		fmt.Fprintf(&b, " token=%q", m.Token)
	}
	if m.Ticket != "" {
		fmt.Fprintf(&b, " ticket=%s", m.Ticket)
	}
	if !m.Scoped {
		b.WriteString(" scoped=false (UNSCOPED whole-surface blanket: this row blocks every future" +
			" finding on the surface regardless of leaf/primitive. If this artifact is a structurally" +
			" distinct primitive, re-scope the ledger row to a precise multi-token needle naming the" +
			" actually-submitted primitive rather than deleting standing protection.)")
		if len(m.SubsumedBy) > 0 {
			fmt.Fprintf(&b, " redundant=true subsumed_by=%v (LIKELY FALSE BLOCK: the actually-submitted"+
				" primitive already has its own precise ticketed row, so this bare token protects"+
				" nothing it does not already protect. This artifact did NOT match the precise needle,"+
				" which is evidence it is a DIFFERENT primitive. Confirm against the named ticket, then"+
				" drop the bare token from the ledger.)", limitStrings(m.SubsumedBy, 4))
		} else {
			b.WriteString(" redundant=false (ORPHAN blanket: no precise ticketed row exists for this" +
				" surface, so the submitted primitive is unrecoverable from the ledger alone." +
				" Re-scoping needs the Apple ticket; do NOT drop this row on ledger evidence alone.)")
		}
	} else {
		b.WriteString(" scoped=true")
	}
	if m.Reason != "" {
		fmt.Fprintf(&b, " reason=%q", m.Reason)
	}
	return b.String()
}

// standingProtectionSource pairs a curated entry with the ledger file it came from, so
// attribution can name the file an operator must edit.
type standingProtectionSource struct {
	Ledger string
	Entry  StandingProtectionEntry
}

func standingProtectionSources(paths ...string) []standingProtectionSource {
	var out []standingProtectionSource
	for _, path := range paths {
		for _, e := range standingProtectionEntries(path) {
			out = append(out, standingProtectionSource{Ledger: path, Entry: e})
		}
	}
	return out
}

func submittedSurfaceSources() []standingProtectionSource {
	return standingProtectionSources(submittedSurfaceLedgerPaths()...)
}

func suppressSources() []standingProtectionSource {
	return standingProtectionSources(dataPath("suppress.json"))
}

// entryScoped reports whether a curated row is precise enough that suppressing on it is
// legitimate standing protection rather than a whole-surface blanket. A multi-token needle is
// inherently scoped (it names a strategy/primitive, not just a framework); a single-token needle
// is scoped only when the row also carries a ticket or a structured discriminator.
func entryScoped(entry StandingProtectionEntry, needleTokens int) bool {
	if needleTokens != 1 {
		return true
	}
	for _, f := range []string{
		entry.Ticket, entry.Strategy, entry.Primitive, entry.RootCauseLocation,
		entry.Component, entry.ComponentClass, entry.Boundary, entry.Package, entry.PackageID,
	} {
		if strings.TrimSpace(f) != "" {
			return true
		}
	}
	return false
}

func newMatch(gate string, src standingProtectionSource, token, rule string, needleTokens int) StandingProtectionMatch {
	return StandingProtectionMatch{
		Gate:   gate,
		Ledger: src.Ledger,
		Token:  token,
		Rule:   rule,
		Reason: src.Entry.Reason,
		Ticket: src.Entry.Ticket,
		Scoped: entryScoped(src.Entry, needleTokens),
	}
}

// limitStrings bounds a slice for operator-readable one-line output.
func limitStrings(v []string, n int) []string {
	if len(v) <= n {
		return v
	}
	return append(append([]string{}, v[:n]...), "...")
}

// preciseNeedlesSubsuming returns the precise, ticketed needles already curated in the
// submitted-surface ledgers whose token sequence CONTAINS the given bare token.
//
// This is the mechanical test for whether a blanket row is redundant. It is derived entirely from
// the ledgers - no surface list, ticket list, or primitive name is hardcoded - so it stays correct
// as the ledgers change.
func preciseNeedlesSubsuming(token string) []string {
	token = strings.ToLower(strings.TrimSpace(token))
	if token == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, src := range submittedSurfaceSources() {
		t := strings.ToLower(strings.TrimSpace(src.Entry.Token))
		needle := tokenizeSurfaceStrategy(t)
		if len(needle) < 2 {
			continue
		}
		var contains bool
		for _, n := range needle {
			if n == token {
				contains = true
				break
			}
		}
		if !contains {
			continue
		}
		label := t
		if tk := strings.TrimSpace(src.Entry.Ticket); tk != "" {
			label += " [" + tk + "]"
		}
		if seen[label] {
			continue
		}
		seen[label] = true
		out = append(out, label)
	}
	return out
}

// withRedundancy annotates an unscoped blanket match with the precise ticketed rows that already
// subsume it. Attribution only; it changes no suppression decision.
func withRedundancy(m StandingProtectionMatch) StandingProtectionMatch {
	if m.Scoped || m.Token == "" {
		return m
	}
	m.SubsumedBy = preciseNeedlesSubsuming(m.Token)
	return m
}

// SubmittedSurfaceMatch is the attributing implementation behind IsSubmittedSurface. It evaluates
// the curated rows in the SAME order and with the SAME predicates as before, and returns the first
// row that matched. Match/no-match behavior is unchanged by construction: IsSubmittedSurface is a
// thin wrapper over this function.
func SubmittedSurfaceMatch(r AttemptResult) (StandingProtectionMatch, bool) {
	const gate = "submitted-surface"
	sources := submittedSurfaceSources()
	for _, src := range sources {
		if submittedSurfaceStructuredMatch(r, src.Entry) {
			// A structured-identity row matched on typed component/boundary/primitive fields,
			// which is always precise regardless of token spelling.
			m := newMatch(gate, src, strings.TrimSpace(src.Entry.Token), "structured-identity", 2)
			return m, true
		}
	}

	var haveToken bool
	for _, src := range sources {
		if strings.TrimSpace(src.Entry.Token) != "" {
			haveToken = true
			break
		}
	}
	if !haveToken {
		// Preserve the original short-circuit: with no tokens at all, only a self-admitting note
		// can still mark this a duplicate.
		if noteAdmitsSubmittedDuplicate(r.Note) {
			return StandingProtectionMatch{Gate: gate, Rule: "note-self-admission", Scoped: true}, true
		}
		return StandingProtectionMatch{}, false
	}

	surfaceTokens := tokenizeSurfaceStrategy(r.Surface)
	strategyTokens := tokenizeSurfaceStrategy(r.Strategy)
	hay := append(append([]string{}, surfaceTokens...), strategyTokens...)
	canonSurfaceTokens := tokenizeSurfaceStrategy(canonicalRunKey(r.Surface))
	canonStrategyTokens := tokenizeSurfaceStrategy(canonicalRunKey(r.Strategy))
	canonHay := append(append([]string{}, canonSurfaceTokens...), canonStrategyTokens...)

	for _, src := range sources {
		t := strings.ToLower(strings.TrimSpace(src.Entry.Token))
		if t == "" {
			continue
		}
		needle := tokenizeSurfaceStrategy(t)
		if len(needle) == 1 {
			if exactTokenMatch(surfaceTokens, needle) || exactTokenMatch(canonSurfaceTokens, needle) {
				return withRedundancy(newMatch(gate, src, t, "surface-token", 1)), true
			}
			if exactTokenMatch(strategyTokens, needle) || exactTokenMatch(canonStrategyTokens, needle) {
				return withRedundancy(newMatch(gate, src, t, "strategy-token", 1)), true
			}
			continue
		}
		if tokenSequenceContains(hay, needle) || tokenSequenceContains(canonHay, needle) {
			return newMatch(gate, src, t, "token-sequence", len(needle)), true
		}
	}
	if noteAdmitsSubmittedDuplicate(r.Note) {
		return StandingProtectionMatch{Gate: gate, Rule: "note-self-admission", Scoped: true}, true
	}
	return StandingProtectionMatch{}, false
}

// SuppressedLeadMatch is the attributing implementation behind IsSuppressedLead, evaluating the
// curated suppress.json rows with the same predicates and order as before.
func SuppressedLeadMatch(r AttemptResult) (StandingProtectionMatch, bool) {
	const gate = "suppressed-lead"
	sources := suppressSources()
	hay := strings.ToLower(r.Surface + " " + r.Strategy + " " + r.Note)
	canonHay := canonicalRunKey(hay)
	hayTokens := tokenizeSurfaceStrategy(hay)
	canonHayTokens := tokenizeSurfaceStrategy(canonHay)

	for _, src := range sources {
		t := strings.ToLower(strings.TrimSpace(src.Entry.Token))
		if t == "" {
			continue
		}
		needle := tokenizeSurfaceStrategy(t)
		if strings.Contains(hay, t) {
			return newMatch(gate, src, t, "substring", len(needle)), true
		}
		if canonHay != hay && strings.Contains(canonHay, t) {
			return newMatch(gate, src, t, "substring", len(needle)), true
		}
		if len(needle) < 2 {
			continue
		}
		if tokenSequenceContains(hayTokens, needle) || tokenSequenceContains(canonHayTokens, needle) {
			return newMatch(gate, src, t, "token-sequence", len(needle)), true
		}
	}
	return StandingProtectionMatch{}, false
}

// UnscopedStandingProtectionTokens returns the curated submitted-surface rows that are bare
// single-token whole-surface blankets: no ticket, no structured discriminator. Each one silently
// blocks every future finding on that surface. Exported so ledger hygiene is enumerable BEFORE a
// finding is lost, instead of being discovered one burnt hunt cycle at a time.
func UnscopedStandingProtectionTokens() []StandingProtectionMatch {
	var out []StandingProtectionMatch
	for _, src := range submittedSurfaceSources() {
		t := strings.ToLower(strings.TrimSpace(src.Entry.Token))
		if t == "" {
			continue
		}
		needle := tokenizeSurfaceStrategy(t)
		if len(needle) != 1 || entryScoped(src.Entry, 1) {
			continue
		}
		out = append(out, withRedundancy(newMatch("submitted-surface", src, t, "surface-token", 1)))
	}
	return out
}
