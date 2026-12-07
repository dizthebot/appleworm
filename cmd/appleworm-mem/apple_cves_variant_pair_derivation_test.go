package main

import "testing"

// chainEntry is the minimal typed manifest row the derivation reads.
func chainEntry(version, build string) map[string]string {
	return map[string]string{"title": "macOS " + version, "version": version, "build": build}
}

// TestAdjacentVariantPairSidesDerivesStatedPair is the RED/GREEN for the defect:
// before this, a caller declaring -blocker missing-pair without restating the two
// builds was rejected outright, so the only remaining route was a prose request
// under work/overseer-source-requests/ that no git oracle can ever retire.
// The chain already holds the adjacency; derivation must return BOTH full sides.
func TestAdjacentVariantPairSidesDerivesStatedPair(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), []map[string]string{
		chainEntry("26.6", "25G72"),
		chainEntry("26.5", "25F71"),
		chainEntry("26.4", "25E246"),
	})
	oldSide, newSide, ok := appleCVEMacOSAdjacentVariantPairSides("26.5")
	if !ok {
		t.Fatal("chain-adjacent version derived no pair; the prose-request fallback this fix removes is back")
	}
	if oldSide != "26.4/25E246" {
		t.Fatalf("old side = %q, want the same-line predecessor 26.4/25E246", oldSide)
	}
	if newSide != "26.5/25F71" {
		t.Fatalf("new side = %q, want the fix build 26.5/25F71", newSide)
	}
}

// TestAdjacentVariantPairSidesFailsClosed is the OPPOSITE-EDGE / must-still-fail
// half. Derivation may only ever fill a pair it can fully name from the chain.
// Every unobservable input must keep returning ok=false so the original hard
// error still fires and no unstageable row enters the producer queue.
func TestAdjacentVariantPairSidesFailsClosed(t *testing.T) {
	chain := []map[string]string{
		chainEntry("26.6", "25G72"),
		chainEntry("26.5", "25F71"),
	}
	cases := []struct {
		name    string
		chain   []map[string]string
		version string
	}{
		// The exact shape of the 20 stale staging requests: a Sonoma row whose
		// version the current-train chain does not carry at all.
		{"version absent from chain", chain, "14.7.7"},
		// Oldest entry has no same-line predecessor to diff against.
		{"no predecessor entry", chain, "26.5"},
		// A side the demand relation could not store is not a pair.
		{"predecessor missing build", []map[string]string{chainEntry("26.6", "25G72"), chainEntry("26.5", "")}, "26.6"},
		{"empty version", chain, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeVariantChainFixture(t, t.TempDir(), tc.chain)
			if oldSide, newSide, ok := appleCVEMacOSAdjacentVariantPairSides(tc.version); ok {
				t.Fatalf("derived %q->%q from an underivable input; the missing-pair guard must still fail closed", oldSide, newSide)
			}
		})
	}
}

// TestAdjacentVariantPairSidesUnreadableChainFailsClosed keeps the unreadable
// manifest distinct from an absent version: neither may invent a pair.
func TestAdjacentVariantPairSidesUnreadableChainFailsClosed(t *testing.T) {
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", t.TempDir()+"/absent.json")
	if _, _, ok := appleCVEMacOSAdjacentVariantPairSides("26.5"); ok {
		t.Fatal("unreadable chain derived a pair; derivation must fail closed on an unobservable manifest")
	}
}

// TestAdjacentVariantPairSidesIgnoresManifestAppendOrder is the neighbouring-valid
// half: the producer APPENDS newly admitted builds, so the live manifest tail is
// not sorted (…26.3.2/25D2140, 26.1/25B78, 26.2/25C56, 26.3/25D125). Deriving by
// array adjacency would hand the demand relation 26.1 as the vulnerable side of a
// 26.3.2 row and queue a multi-GB download of the wrong build. The predecessor must
// come from version order, which is stable under any append order.
func TestAdjacentVariantPairSidesIgnoresManifestAppendOrder(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), []map[string]string{
		chainEntry("26.4", "25E246"),
		chainEntry("26.3.2", "25D2140"),
		chainEntry("26.1", "25B78"),
		chainEntry("26.2", "25C56"),
		chainEntry("26.3", "25D125"),
	})
	oldSide, newSide, ok := appleCVEMacOSAdjacentVariantPairSides("26.3.2")
	if !ok {
		t.Fatal("out-of-order manifest derived no pair")
	}
	if oldSide != "26.3/25D125" {
		t.Fatalf("old side = %q, want the greatest strictly-older version 26.3/25D125, not the array neighbour", oldSide)
	}
	if newSide != "26.3.2/25D2140" {
		t.Fatalf("new side = %q, want 26.3.2/25D2140", newSide)
	}
}
