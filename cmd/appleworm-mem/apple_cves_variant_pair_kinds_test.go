package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// liveShapedChain mirrors the SHAPE of the live
// data/intel/macos_variant_targets.json at the time of both measured misses:
// a 27.0 beta run written newest-first, sitting above the shipping 26.x line
// that was appended earlier. No build here is hardcoded into the producer; the
// fixture exists so the test can assert against known bytes.
func liveShapedChain() []map[string]string {
	return []map[string]string{
		chainEntry("27.0", "26A428"),
		chainEntry("27.0", "26A5425a"),
		chainEntry("27.0", "26A5421a"),
		chainEntry("27.0", "26A5416b"),
		chainEntry("27.0", "26A5388g"),
		chainEntry("26.6.1", "25G76"),
		chainEntry("26.6", "25G72"),
		chainEntry("26.5", "25F71"),
	}
}

func pairOfKind(pairs []appleCVEVariantPair, kind string) []appleCVEVariantPair {
	var out []appleCVEVariantPair
	for _, p := range pairs {
		if p.PairKind == kind {
			out = append(out, p)
		}
	}
	return out
}

func hasPair(pairs []appleCVEVariantPair, kind, oldBuild, newBuild string) bool {
	for _, p := range pairs {
		if p.PairKind == kind && p.OldBuild == oldBuild && p.NewBuild == newBuild {
			return true
		}
	}
	return false
}

// TestVariantPairsEmitTheTwoWindowsTheSinglePairRuleHid is the RED/GREEN for the
// defect. Before this producer, a 27.0 row derived exactly ONE pair --
// 26A5425a -> 26A428 -- and both measured misses lived in windows that pair
// cannot see:
//
//	CVE-2026-43690  fix = 4-of-794 fn delta at 26A5388g -> 26A5416b (mid-beta)
//	CVE-2026-65365  fix batch = 25G76 -> 26A5388g (train boundary)
//
// Both kernelcaches for both pairs were already staged on the host. Nothing
// asked for the diff, so APPLEWORM audited post-fix bytes and wrote a false
// "length-trust class EXHAUSTED" wall.
func TestVariantPairsEmitTheTwoWindowsTheSinglePairRuleHid(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), liveShapedChain())
	pairs := appleCVEMacOSVariantPairsForVersion("27.0")
	if !hasPair(pairs, appleCVEVariantPairKindIntraTrainBeta, "26A5388g", "26A5416b") {
		t.Fatalf("intra-train beta pair 26A5388g->26A5416b absent; CVE-2026-43690's whole fix delta stays invisible. got %+v", pairs)
	}
	if !hasPair(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta, "25G76", "26A5388g") {
		t.Fatalf("train-boundary pair 25G76->26A5388g absent; the nine-CVE SMB batch stays invisible. got %+v", pairs)
	}
	// The whole beta run must be walked, not just its ends.
	for _, want := range [][2]string{
		{"26A5388g", "26A5416b"},
		{"26A5416b", "26A5421a"},
		{"26A5421a", "26A5425a"},
	} {
		if !hasPair(pairs, appleCVEVariantPairKindIntraTrainBeta, want[0], want[1]) {
			t.Fatalf("consecutive beta pair %s->%s absent; the run is not fully walked. got %+v", want[0], want[1], pairs)
		}
	}
}

// TestVariantPairsKeepSameLinePairFirstAndUnchanged is the neighbouring-valid
// half: this producer is ADDITIVE. The same-line pair every readiness gate
// already resolves must still be produced, still be byte-identical to
// appleCVEMacOSAdjacentVariantPairSides, and must be reported exactly once --
// the newest consecutive beta pair IS the same-line pair and must not be
// double-counted under two kinds.
func TestVariantPairsKeepSameLinePairFirstAndUnchanged(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), liveShapedChain())
	pairs := appleCVEMacOSVariantPairsForVersion("27.0")
	if len(pairs) == 0 {
		t.Fatal("no pairs derived at all")
	}
	oldSide, newSide, ok := appleCVEMacOSAdjacentVariantPairSides("27.0")
	if !ok {
		t.Fatal("the pre-existing same-line chooser stopped resolving; this change must be additive")
	}
	wantOldVersion, wantOldBuild, _ := intelligence.ParseAppleCVEVariantPairSide(oldSide)
	wantNewVersion, wantNewBuild, _ := intelligence.ParseAppleCVEVariantPairSide(newSide)
	first := pairs[0]
	if first.PairKind != appleCVEVariantPairKindSameLine ||
		first.OldBuild != wantOldBuild || first.NewBuild != wantNewBuild ||
		first.OldVersion != wantOldVersion || first.NewVersion != wantNewVersion {
		t.Fatalf("first pair = %+v, want the unchanged same-line pair %s/%s -> %s/%s",
			first, wantOldVersion, wantOldBuild, wantNewVersion, wantNewBuild)
	}
	if got := len(pairOfKind(pairs, appleCVEVariantPairKindSameLine)); got != 1 {
		t.Fatalf("same-line pairs = %d, want exactly 1", got)
	}
	seen := map[string]bool{}
	for _, p := range pairs {
		key := p.OldBuild + "->" + p.NewBuild
		if seen[key] {
			t.Fatalf("pair %s emitted under two kinds; dedupe on (old,new) is broken: %+v", key, pairs)
		}
		seen[key] = true
	}
}

// TestVariantPairsDoNotInflateDemandForMidTrainRows is the must-still-be-narrow
// half. The train-boundary pair belongs to the row whose line OPENS the train.
// A mid-train row like 26.6 must not demand it: staging a boundary input for
// every dotted row would queue multi-GB downloads no 26.6 audit ever reads.
func TestVariantPairsDoNotInflateDemandForMidTrainRows(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), liveShapedChain())
	pairs := appleCVEMacOSVariantPairsForVersion("26.6")
	if got := pairOfKind(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta); len(got) != 0 {
		t.Fatalf("mid-train row 26.6 demanded a train-boundary pair %+v; only the train-opening line may", got)
	}
	if got := pairOfKind(pairs, appleCVEVariantPairKindIntraTrainBeta); len(got) != 0 {
		t.Fatalf("single-entry line 26.6 invented beta pairs %+v", got)
	}
	if len(pairOfKind(pairs, appleCVEVariantPairKindSameLine)) != 1 {
		t.Fatalf("mid-train row lost its same-line pair: %+v", pairs)
	}
}

// TestVariantPairsResolveTrainOnlyRowVersion covers the exact rows this fix
// targets. A first-of-train CVE row is filed as "macOS 27" while the manifest
// writes "27.0", so equality on the normalized version matches nothing. Those
// rows previously derived NO pair at all and parked as
// no-same-line-predecessor -- which is true for the same-line pair and false
// for both new kinds.
func TestVariantPairsResolveTrainOnlyRowVersion(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), liveShapedChain())
	pairs := appleCVEMacOSVariantPairsForVersion("27")
	if !hasPair(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta, "25G76", "26A5388g") {
		t.Fatalf("train-only row version 27 derived no boundary pair; the first-of-train rows stay blind. got %+v", pairs)
	}
	if !hasPair(pairs, appleCVEVariantPairKindIntraTrainBeta, "26A5388g", "26A5416b") {
		t.Fatalf("train-only row version 27 derived no beta pair. got %+v", pairs)
	}
}

// TestVariantPairsIgnoreManifestAppendOrder keeps the append-order invariant the
// single-pair chooser already defends: the boundary's old side is the NEWEST
// entry of the newest strictly-older train, wherever it sits in the file.
func TestVariantPairsIgnoreManifestAppendOrder(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), []map[string]string{
		chainEntry("27.0", "26A5416b"),
		chainEntry("26.5", "25F71"),
		chainEntry("27.0", "26A5388g"),
		chainEntry("26.6.1", "25G76"),
		chainEntry("26.6", "25G72"),
	})
	pairs := appleCVEMacOSVariantPairsForVersion("27.0")
	if !hasPair(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta, "25G76", "26A5388g") {
		t.Fatalf("boundary old side was taken from array position, not version order: %+v", pairs)
	}
	if !hasPair(pairs, appleCVEVariantPairKindIntraTrainBeta, "26A5388g", "26A5416b") {
		t.Fatalf("beta run ordered by array position instead of newest-first run order: %+v", pairs)
	}
}

// TestVariantPairsAddStagedFallbackWithoutDroppingIdealDemand pins the
// cross-train producer failure from CVE-2026-43684: the newest shipping build
// can be named by the manifest but not staged, while an older build from the
// same train is already usable. The usable pair must be additive so the ideal
// build remains demanded for later staging.
func TestVariantPairsAddStagedFallbackWithoutDroppingIdealDemand(t *testing.T) {
	chain := append([]map[string]string{chainEntry("26.6.2", "25G83")}, liveShapedChain()...)
	writeVariantChainFixture(t, t.TempDir(), chain)
	pairs := appleCVEMacOSVariantPairsForVersionWithStaged("27.0", func(build string) bool {
		return build == "25G76"
	})
	if !hasPair(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta, "25G83", "26A5388g") {
		t.Fatalf("ideal newest-shipping pair was dropped; missing-build demand would disappear: %+v", pairs)
	}
	if !hasPair(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta, "25G76", "26A5388g") {
		t.Fatalf("staged same-train fallback absent; already-diffable pair stays blocked: %+v", pairs)
	}
	if hasPair(pairs, appleCVEVariantPairKindShippingToNextTrainFirstBeta, "25F71", "26A5388g") {
		t.Fatalf("unstaged older build was emitted as a fallback: %+v", pairs)
	}
}

// TestVariantPairsFailClosed is the must-still-fail half. A pair that cannot be
// fully named from the chain cannot be staged, and inventing one would put an
// unstageable row into the producer queue.
func TestVariantPairsFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		chain   []map[string]string
		version string
	}{
		{"empty version", liveShapedChain(), ""},
		{"version absent from chain", liveShapedChain(), "14.7.7"},
		{"single entry has no neighbour", []map[string]string{chainEntry("27.0", "26A428")}, "27.0"},
		{"line entries missing builds", []map[string]string{chainEntry("27.0", ""), chainEntry("27.0", "")}, "27.0"},
		{"non-numeric version", liveShapedChain(), "beta"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeVariantChainFixture(t, t.TempDir(), tc.chain)
			if pairs := appleCVEMacOSVariantPairsForVersion(tc.version); len(pairs) != 0 {
				t.Fatalf("derived %+v from an underivable input; the producer must fail closed", pairs)
			}
		})
	}
}

// TestVariantPairsUnreadableChainFailsClosed keeps an unobservable manifest
// distinct from an absent version: neither may invent a pair.
func TestVariantPairsUnreadableChainFailsClosed(t *testing.T) {
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", t.TempDir()+"/absent.json")
	if pairs := appleCVEMacOSVariantPairsForVersion("27.0"); len(pairs) != 0 {
		t.Fatalf("unreadable chain derived %+v; must fail closed", pairs)
	}
}

// TestVariantDemandReportCarriesTypedPairKinds is the consumer half: the
// derivation is only a fix if the demand report a stager reads actually carries
// the new windows AND the kind that explains each one. Structured field, never
// prose (CLAUDE.md "Structured signals, not substring matching").
func TestVariantDemandReportCarriesTypedPairKinds(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), liveShapedChain())
	row := noSameLineRow("27.0", "apple-cve-cve-2026-65365-macos-27-smb")
	row.StatusSubstatus = "queued-diff"
	report := buildAppleCVEVariantDemandReportForRows(nil, []intelligence.AppleCVEMatrixRow{row})
	kinds := map[string]bool{}
	boundary := false
	for _, p := range report.DerivedPairs {
		if p.LeadKey != row.LeadKey {
			t.Fatalf("derived pair bound to the wrong lead: %+v", p)
		}
		kinds[p.PairKind] = true
		if p.PairKind == appleCVEVariantPairKindShippingToNextTrainFirstBeta &&
			p.OldBuild == "25G76" && p.NewBuild == "26A5388g" {
			boundary = true
		}
	}
	if !boundary {
		t.Fatalf("variant-demand carries no shipping-to-next-train-first-beta pair: %+v", report.DerivedPairs)
	}
	for _, want := range []string{
		appleCVEVariantPairKindSameLine,
		appleCVEVariantPairKindIntraTrainBeta,
		appleCVEVariantPairKindShippingToNextTrainFirstBeta,
	} {
		if !kinds[want] {
			t.Fatalf("demand report lost pair kind %q: %+v", want, report.DerivedPairs)
		}
	}
	// The boundary build must now be DEMANDED, not silently dropped: that is the
	// whole point -- the stager could never have been asked for it before.
	demanded := false
	for _, b := range append(append([]string(nil), report.StagedBuilds...), missingBuildNames(report)...) {
		if b == "26A5388g" {
			demanded = true
		}
	}
	if !demanded {
		t.Fatalf("26A5388g is not reported as demanded by any side: staged=%v missing=%v", report.StagedBuilds, missingBuildNames(report))
	}
}

// TestVariantDemandReportIgnoresNonQueuedRows is the opposite-edge for the
// consumer: widening the pair set must not widen WHICH rows generate demand.
// Only host-actionable needs-diff/queued-diff and needs-diff/missing-version-cache
// rows may (the latter is demoted there by repair so the producer services it).
func TestVariantDemandReportIgnoresNonQueuedRows(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), liveShapedChain())
	row := noSameLineRow("27.0", "apple-cve-cve-2026-65365-macos-27-smb")
	row.StatusSubstatus = "evidence-ref-missing"
	report := buildAppleCVEVariantDemandReportForRows(nil, []intelligence.AppleCVEMatrixRow{row})
	if len(report.DerivedPairs) != 0 {
		t.Fatalf("a non-queued-diff row generated derived demand %+v; row admission must be unchanged", report.DerivedPairs)
	}
}

func missingBuildNames(report appleCVEVariantDemandReport) []string {
	var out []string
	for _, b := range report.MissingBuilds {
		out = append(out, b.Build)
	}
	return out
}

func TestVariantPairsTrainAliasDoesNotSweepPointRelease(t *testing.T) {
	writeVariantChainFixture(t, t.TempDir(), []map[string]string{
		chainEntry("27.1", "26B100"),
		chainEntry("27.0", "26A428"),
		chainEntry("27.0", "26A5425a"),
		chainEntry("26.6", "25G72"),
	})

	pairs := appleCVEMacOSVariantPairsForVersion("27")
	for _, pair := range pairs {
		if pair.NewVersion == "27.1" || pair.NewBuild == "26B100" || pair.OldVersion == "27.1" || pair.OldBuild == "26B100" {
			t.Fatalf("row version 27 must not sweep independent 27.1 line: %+v", pairs)
		}
	}
	if !hasPair(pairs, appleCVEVariantPairKindIntraTrainBeta, "26A5425a", "26A428") {
		t.Fatalf("row version 27 should still match 27.0 aliases: %+v", pairs)
	}
}
