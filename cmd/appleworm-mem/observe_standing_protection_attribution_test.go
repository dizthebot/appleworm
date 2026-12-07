package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func attrLedgers(t *testing.T, submitted string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "learning"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "submitted_surfaces.json"), []byte(submitted), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "learning", "suppress.json"),
		[]byte(`{"version":1,"kind":"standing-protection","entries":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
}

// The failure this fixes: a real Gate-0 artifact refused by an UNSCOPED whole-surface token used to
// print only the catch-all guess, so the blocking row had to be reverse-engineered by hand.
func TestObserveAttributionNamesUnscopedBlockingToken(t *testing.T) {
	attrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication","reason":"legacy curated submitted-surface entry omitted reason; token retained for standing protection"}
	]}`)

	got := observeStandingProtectionAttribution(learning.AttemptResult{
		Surface: "CoreSymbolication", Strategy: "shmem-double-fetch", Outcome: "crashed",
	})
	if got == "" {
		t.Fatal("attribution empty for an artifact blocked by a curated token")
	}
	for _, want := range []string{"coresymbolication", "submitted_surfaces.json", "scoped=false", "surface-token"} {
		if !strings.Contains(got, want) {
			t.Errorf("attribution %q must contain %q so the blocking row is actionable without a probe", got, want)
		}
	}
}

// Opposite edge: a correctly SCOPED ticket-bearing row still attributes, but must not be reported
// as an unscoped blanket — otherwise the diagnostic would nag operators to re-scope valid rows.
func TestObserveAttributionMarksScopedRowScoped(t *testing.T) {
	attrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication-lc-segment-64-nsects-oob-type-confusion","reason":"OE900000000011 Addressed","ticket":"OE900000000011"}
	]}`)

	got := observeStandingProtectionAttribution(learning.AttemptResult{
		Surface: "CoreSymbolication", Strategy: "lc segment 64 nsects oob type confusion", Outcome: "crashed",
	})
	if got == "" {
		t.Fatal("a scoped row that genuinely suppresses must still be attributed")
	}
	if strings.Contains(got, "scoped=false") {
		t.Errorf("attribution %q wrongly flags a ticket-bearing multi-token row as an unscoped blanket", got)
	}
	if !strings.Contains(got, "OE900000000011") {
		t.Errorf("attribution %q should name the ticket", got)
	}
}

// MUST-STILL-FAIL guard: when NO standing-protection row matched, attribution must stay empty so
// observeMissingFindingReason keeps ownership and the loud missing-Gate-0-artifact exit(2) path is
// not masked by a fabricated suppression explanation.
func TestObserveAttributionEmptyWhenNoLedgerRowMatched(t *testing.T) {
	attrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication-lc-segment-64-nsects-oob-type-confusion","reason":"OE900000000011","ticket":"OE900000000011"}
	]}`)

	got := observeStandingProtectionAttribution(learning.AttemptResult{
		Surface: "BrandNewSurface", Strategy: "brand-new-primitive", Outcome: "crashed",
	})
	if got != "" {
		t.Fatalf("attribution invented %q for an artifact no curated row blocks; the missing-artifact reason must keep ownership", got)
	}
	// And the Gate-0 reason path must still demand the artifact field, unchanged.
	reason := observeMissingFindingReason("crashed", "", "")
	if !strings.HasPrefix(reason, "a novel/converted") {
		t.Errorf("missing-Gate-0-artifact reason regressed: %q", reason)
	}
}

// A pre-target/non-artifact outcome must never be attributed to standing protection.
func TestObserveAttributionIgnoresNonArtifactOutcomes(t *testing.T) {
	attrLedgers(t, `{"version":1,"kind":"standing-protection","entries":[
		{"token":"coresymbolication","reason":"legacy curated submitted-surface entry omitted reason"}
	]}`)

	if got := observeStandingProtectionAttribution(learning.AttemptResult{
		Surface: "CoreSymbolication", Strategy: "shmem-double-fetch", Outcome: "hold",
	}); got != "" {
		t.Errorf("outcome=hold attributed to standing protection: %q", got)
	}
}
