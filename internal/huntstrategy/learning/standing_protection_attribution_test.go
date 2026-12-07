package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeAttrLedgers points the learning store at a temp dir carrying a submitted-surface ledger
// and a suppress ledger, so attribution is checked against curated rows we control.
func writeAttrLedgers(t *testing.T, submitted, suppress string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "learning"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "submitted_surfaces.json"), []byte(submitted), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "learning", "suppress.json"), []byte(suppress), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
}

const emptyAttrLedger = `{"version":1,"kind":"standing-protection","entries":[]}`

// TestSubmittedSurfaceMatchAttributesUnscopedBlanketToken is the RED case for the
// coresymbolication class: a bare single-token whole-surface needle with a placeholder reason and
// no ticket blanket-blocks every future finding on that surface. Suppression itself is correct
// standing protection and must NOT change; what was missing is ATTRIBUTION — the loop could not
// say which ledger row did it, so a hunter burned a cycle and a source request to find out.
func TestSubmittedSurfaceMatchAttributesUnscopedBlanketToken(t *testing.T) {
	writeAttrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication","reason":"legacy curated submitted-surface entry omitted reason; token retained for standing protection"}
	]}`, emptyAttrLedger)

	r := AttemptResult{Surface: "CoreSymbolication", Strategy: "shmem-double-fetch", Outcome: "crashed"}

	if !IsSubmittedSurface(r) {
		t.Fatal("suppression regressed: the curated token must still bite")
	}
	m, ok := SubmittedSurfaceMatch(r)
	if !ok {
		t.Fatal("SubmittedSurfaceMatch returned ok=false while IsSubmittedSurface returned true")
	}
	if m.Token != "coresymbolication" {
		t.Errorf("Token = %q, want the exact blocking needle %q", m.Token, "coresymbolication")
	}
	if m.Gate != "submitted-surface" {
		t.Errorf("Gate = %q, want submitted-surface", m.Gate)
	}
	if !strings.Contains(m.Ledger, "submitted_surfaces.json") {
		t.Errorf("Ledger = %q, want the file that carried the row", m.Ledger)
	}
	if m.Rule != "surface-token" {
		t.Errorf("Rule = %q, want surface-token", m.Rule)
	}
	if m.Scoped {
		t.Error("Scoped = true for a bare whole-surface token with no ticket and a placeholder reason; that is the blanket class and must report Scoped=false")
	}
	if !strings.Contains(m.String(), "coresymbolication") {
		t.Errorf("String() = %q, must name the blocking token", m.String())
	}
}

// Opposite edge 1: a PRECISE ticket-bearing needle is legitimate standing protection and must
// report Scoped=true, so the diagnostic does not nag operators to re-scope a correct row.
func TestSubmittedSurfaceMatchMarksPreciseTicketedTokenScoped(t *testing.T) {
	writeAttrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication-lc-segment-64-nsects-oob-type-confusion","reason":"OE900000000011 Addressed","ticket":"OE900000000011"}
	]}`, emptyAttrLedger)

	r := AttemptResult{Surface: "CoreSymbolication", Strategy: "lc-segment-64 nsects oob type confusion", Outcome: "crashed"}
	m, ok := SubmittedSurfaceMatch(r)
	if !ok {
		t.Fatal("precise ticketed token must still suppress its own re-fire")
	}
	if !m.Scoped {
		t.Error("Scoped = false for a multi-token ticket-bearing needle; that row is correctly scoped")
	}
	if m.Ticket != "OE900000000011" {
		t.Errorf("Ticket = %q, want the curated ticket", m.Ticket)
	}
}

// Opposite edge 2: a structurally DISTINCT primitive on the same surface must stay huntable once
// the ledger row is precise. This is the whole point of scoping and must never regress.
func TestSubmittedSurfaceMatchLeavesDistinctPrimitiveHuntable(t *testing.T) {
	writeAttrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication-lc-segment-64-nsects-oob-type-confusion","reason":"OE900000000011 Addressed","ticket":"OE900000000011"}
	]}`, emptyAttrLedger)

	r := AttemptResult{Surface: "CoreSymbolication", Strategy: "shmem-double-fetch", Outcome: "crashed"}
	if IsSubmittedSurface(r) {
		t.Fatal("a distinct primitive on the same surface must not be blanket-suppressed by a scoped token")
	}
	if _, ok := SubmittedSurfaceMatch(r); ok {
		t.Error("SubmittedSurfaceMatch must agree with IsSubmittedSurface: no match means no attribution")
	}
}

// Opposite edge 3: the leak-side gate must attribute to ITS ledger, not the crash/flag one.
func TestSuppressedLeadMatchAttributesToSuppressLedger(t *testing.T) {
	writeAttrLedgers(t, emptyAttrLedger, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"kmditemlatitude","reason":"legacy curated entry omitted reason"}
	]}`)

	r := AttemptResult{Surface: "Spotlight", Strategy: "kMDItemLatitude geo leak", Outcome: "leaked"}
	if !IsSuppressedLead(r) {
		t.Fatal("suppression regressed: the curated leak token must still bite")
	}
	m, ok := SuppressedLeadMatch(r)
	if !ok {
		t.Fatal("SuppressedLeadMatch returned ok=false while IsSuppressedLead returned true")
	}
	if m.Gate != "suppressed-lead" {
		t.Errorf("Gate = %q, want suppressed-lead", m.Gate)
	}
	if !strings.Contains(m.Ledger, "suppress.json") {
		t.Errorf("Ledger = %q, want suppress.json", m.Ledger)
	}
	if m.Token != "kmditemlatitude" {
		t.Errorf("Token = %q, want the blocking needle", m.Token)
	}
}

// Opposite edge 4 (must-still-fail): with EMPTY ledgers nothing may be attributed. Guards against
// an attribution helper that invents a match and makes every unbanked observe look suppressed.
func TestStandingProtectionMatchReportsNothingOnEmptyLedgers(t *testing.T) {
	writeAttrLedgers(t, emptyAttrLedger, emptyAttrLedger)

	r := AttemptResult{Surface: "BrandNewSurface", Strategy: "brand-new-strategy", Outcome: "crashed"}
	if m, ok := SubmittedSurfaceMatch(r); ok {
		t.Errorf("SubmittedSurfaceMatch invented a match %+v on empty ledgers", m)
	}
	if m, ok := SuppressedLeadMatch(r); ok {
		t.Errorf("SuppressedLeadMatch invented a match %+v on empty ledgers", m)
	}
}

// Opposite edge 5: attribution must agree with the gate across the live curated ledgers for a
// sample of real rows, so the two can never drift apart in production.
func TestStandingProtectionMatchAgreesWithGateOnLiveLedgers(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")
	for _, r := range []AttemptResult{
		{Surface: "CoreSymbolication", Strategy: "shmem-double-fetch", Outcome: "crashed"},
		{Surface: "Spotlight", Strategy: "kmditemlatitude", Outcome: "leaked"},
		{Surface: "TotallyNovelSurface", Strategy: "totally-novel-strategy", Outcome: "crashed"},
	} {
		_, ok := SubmittedSurfaceMatch(r)
		if got := IsSubmittedSurface(r); got != ok {
			t.Errorf("%s/%s: IsSubmittedSurface=%v but SubmittedSurfaceMatch ok=%v", r.Surface, r.Strategy, got, ok)
		}
		_, lok := SuppressedLeadMatch(r)
		if got := IsSuppressedLead(r); got != lok {
			t.Errorf("%s/%s: IsSuppressedLead=%v but SuppressedLeadMatch ok=%v", r.Surface, r.Strategy, got, lok)
		}
	}
}

// TestUnscopedStandingProtectionTokensEnumeratesBlanketRows is the proactive half: the blanket
// class must be enumerable BEFORE it refuses a finding, not discovered one burnt cycle at a time.
func TestUnscopedStandingProtectionTokensEnumeratesBlanketRows(t *testing.T) {
	writeAttrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"espresso","reason":"legacy curated submitted-surface entry omitted reason"},
		{"token":"octagon","reason":"legacy curated submitted-surface entry omitted reason"},
		{"token":"appleh264sw","reason":"0-click mp4 thumbnail","ticket":"OE9000000000019"},
		{"token":"quicklook-usd-mail-attachment-pixels","reason":"multi-token needle is inherently scoped"},
		{"token":"iogpu","reason":"single token but names a structured primitive","primitive":"resource-id-reuse-uaf"}
	]}`, emptyAttrLedger)

	got := UnscopedStandingProtectionTokens()
	var names []string
	for _, m := range got {
		names = append(names, m.Token)
		if m.Scoped {
			t.Errorf("%q reported in the unscoped list but Scoped=true", m.Token)
		}
		if !strings.Contains(m.Ledger, "submitted_surfaces.json") {
			t.Errorf("%q must name the ledger file an operator has to edit, got %q", m.Token, m.Ledger)
		}
	}
	want := map[string]bool{"espresso": true, "octagon": true}
	if len(names) != len(want) {
		t.Fatalf("unscoped tokens = %v, want exactly %v", names, want)
	}
	for _, n := range names {
		if !want[n] {
			t.Errorf("%q wrongly reported as an unscoped blanket", n)
		}
	}
}

// Opposite edge (must-still-be-empty): a ledger of only precise rows must report zero blanket
// tokens, so the doctor WARN cannot become permanent background noise that operators learn to skip.
func TestUnscopedStandingProtectionTokensEmptyForPreciseLedger(t *testing.T) {
	writeAttrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"appleh264sw","reason":"0-click mp4 thumbnail","ticket":"OE9000000000019"},
		{"token":"coresymbolication-lc-segment-64-nsects-oob-type-confusion","reason":"OE900000000011","ticket":"OE900000000011"}
	]}`, emptyAttrLedger)

	if got := UnscopedStandingProtectionTokens(); len(got) != 0 {
		t.Fatalf("precise ledger reported %d unscoped token(s): %v", len(got), got)
	}
}

// Curated live ledgers must never retain a blanket row after a ticket-bearing precise row
// subsumes it. The precise row already protects the submitted primitive; retaining the blanket
// only suppresses structurally distinct findings on the same surface.
func TestLiveStandingProtectionHasNoRedundantBlankets(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	for _, m := range UnscopedStandingProtectionTokens() {
		if len(m.SubsumedBy) != 0 {
			t.Errorf("redundant blanket %q remains; precise protection=%v", m.Token, m.SubsumedBy)
		}
	}

	precise := AttemptResult{
		Surface:  "CoreSymbolication",
		Strategy: "lc-segment-64-nsects-oob-type-confusion",
		Outcome:  "crashed",
	}
	if !IsSubmittedSurface(precise) {
		t.Fatal("precise ticket-bearing CoreSymbolication primitive lost standing protection")
	}
	distinct := AttemptResult{
		Surface:  "CoreSymbolication",
		Strategy: "shmem-double-fetch",
		Outcome:  "crashed",
	}
	if IsSubmittedSurface(distinct) {
		t.Fatal("distinct CoreSymbolication sibling is still blanket-suppressed")
	}
}

// Curated live ledgers must not carry any bare whole-surface blanket. A legacy alias without a
// ticket or structured discriminator suppresses every future primitive on that surface; precise
// portal rows or multi-token primitive aliases must carry standing protection instead.
func TestLiveStandingProtectionHasNoUnscopedBlankets(t *testing.T) {
	SetDataRoot(filepath.Join("..", "..", "..", "data", "learning"))
	defer SetDataRoot("data/learning")

	if got := UnscopedStandingProtectionTokens(); len(got) != 0 {
		var names []string
		for _, m := range got {
			names = append(names, m.Token)
		}
		t.Fatalf("live submitted-surface ledger retains %d unscoped blanket(s): %v", len(got), names)
	}
}
