package variantdiff

import (
	"strings"
	"testing"
)

// TestRecordBenignCodegenFalsePositiveTeachesSuppressor is the exact repro of
// the defect: before this writer existed, a hunter disproof of pure compiler
// codegen churn could never reach BenignCodegenWatchlistMatch, so the differ
// re-emitted the same phantom on every build.
func TestRecordBenignCodegenFalsePositiveTeachesSuppressor(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	if BenignCodegenWatchlistMatch("_lzh_read_blocks", "cmp w8, #3 ; b.hi") {
		t.Fatalf("watchlist must start empty")
	}
	added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{
		LeadID: "ipsw-cross-version-diff:macos:ipswxd-9a8a8c2d0602b3a9",
		Symbol: "_lzh_read_blocks",
		Why:    "compare-chain-to-jump-table lowering only; no attacker field or guard delta",
	})
	if err != nil || !added {
		t.Fatalf("RecordBenignCodegenFalsePositive() = (%v, %v), want (true, nil)", added, err)
	}
	if !BenignCodegenWatchlistMatch("_lzh_read_blocks", "cmp w8, #3 ; b.hi") {
		t.Fatalf("disproved codegen phantom did not reach the suppressor")
	}

	// Idempotent: a second disproof of the same symbol must not duplicate.
	added, err = RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: "_lzh_read_blocks"})
	if err != nil || added {
		t.Fatalf("second record = (%v, %v), want (false, nil)", added, err)
	}
	wl, err := loadBenignCodegenWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadBenignCodegenWatchlist: %v", err)
	}
	if len(wl.Patterns) != 1 {
		t.Fatalf("patterns = %d, want 1", len(wl.Patterns))
	}
}

// TestRecordBenignCodegenFalsePositiveRefusesOverBroadSuppression is the
// opposite edge: a suppressor that accepts a bare wildcard would blind the
// differ to every guard diff on the image.
func TestRecordBenignCodegenFalsePositiveRefusesOverBroadSuppression(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	for _, symbol := range []string{"", "   ", "*", "**", "?", "*?*"} {
		added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: symbol})
		if err == nil || added {
			t.Fatalf("symbol %q accepted; over-broad suppression must be refused", symbol)
		}
	}
	added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: "_ok_symbol", DisasmGlob: "*"})
	if err == nil || added {
		t.Fatalf("bare-wildcard disasm glob accepted; want refusal")
	}
	if BenignCodegenWatchlistMatch("_anything", "any disasm") {
		t.Fatalf("a refused entry must not be written")
	}
}

// TestRecordBenignCodegenFalsePositiveHonoursClassifierCorrection proves the
// reversal channel still wins: a symbol a prior retrospective proved was NOT
// benign codegen can never be re-suppressed by a later disproof.
func TestRecordBenignCodegenFalsePositiveHonoursClassifierCorrection(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	root := missFixDataRoot()
	wl, err := loadClassifierCorrectionWatchlist(root)
	if err != nil {
		t.Fatalf("loadClassifierCorrectionWatchlist: %v", err)
	}
	wl.Corrections = append(wl.Corrections, ClassifierCorrectionEntry{
		Symbol:   "_real_patched_leaf",
		WhyWrong: "APPLEWORM wrongly dropped a real bounds fix as codegen",
	})
	if err := saveClassifierCorrectionWatchlist(root, wl); err != nil {
		t.Fatalf("saveClassifierCorrectionWatchlist: %v", err)
	}

	added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: "_real_patched_leaf", OldBuild: "25G76", NewBuild: "26A5388g"})
	if added || err == nil || !strings.Contains(err.Error(), "classifier correction") {
		t.Fatalf("RecordBenignCodegenFalsePositive() = (%v, %v), want refusal citing the classifier correction", added, err)
	}
	if BenignCodegenWatchlistMatch("_real_patched_leaf", "any") {
		t.Fatalf("a corrected symbol must never be re-suppressed")
	}

	// Neighbouring symbols on the same image stay teachable.
	added, err = RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: "_sibling_leaf"})
	if err != nil || !added {
		t.Fatalf("sibling symbol = (%v, %v), want (true, nil)", added, err)
	}
}

func TestRetrospectiveDisproofOverridesOnlySameLeadOnExactPair(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())
	lead := LeadRef{ID: "ipswxd-test-phantom", TargetFunction: "_ParsePictureBlock"}
	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead: lead, Class: MissClassBenignCodegenFalseNegative,
		Details: "initial classification", Pattern: "same body", AddedBy: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	input := BenignCodegenPatternInput{LeadID: lead.ID, Symbol: lead.TargetFunction,
		OldBuild: "26A5388g", NewBuild: "26A5416b"}
	if added, err := RecordBenignCodegenFalsePositive(input); err != nil || !added {
		t.Fatalf("same-lead exact-pair disproof = (%v, %v), want added", added, err)
	}
	if !BenignCodegenWatchlistMatch(lead.TargetFunction, "same body", input.OldBuild, input.NewBuild) {
		t.Fatal("exact pair not suppressed")
	}
	if BenignCodegenWatchlistMatch(lead.TargetFunction, "same body", "26A5416b", "26A5425a") {
		t.Fatal("unproven pair suppressed")
	}
	// Same lead without builds is allowed as a same-pass self-conflict.
	if added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{
		LeadID: lead.ID, Symbol: lead.TargetFunction, Why: "same-pass killed-fp",
	}); err != nil || !added {
		t.Fatalf("same-lead same-pass disproof = (%v, %v), want added", added, err)
	}
	// Other-lead or stale corrections remain authoritative.
	if added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{
		LeadID: "ipswxd-other", Symbol: lead.TargetFunction, OldBuild: input.OldBuild, NewBuild: input.NewBuild,
	}); added || err == nil {
		t.Fatalf("other-lead disproof = (%v, %v), want refusal", added, err)
	}
}

func TestBenignCodegenNamespacedLeadMatchesCorrectionOnlyOnExactPair(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())
	root := missFixDataRoot()
	if err := saveClassifierCorrectionWatchlist(root, &ClassifierCorrectionWatchlist{Corrections: []ClassifierCorrectionEntry{{
		Symbol: "sub_22092ef10", LeadID: "ipswxd-e4949bf2b79e48f8", AddedUnix: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	input := BenignCodegenPatternInput{LeadID: "ipsw-cross-version-diff:ios:ipswxd-e4949bf2b79e48f8", Symbol: "sub_22092ef10", OldBuild: "23F84", NewBuild: "23G71"}
	if added, err := RecordBenignCodegenFalsePositive(input); err != nil || !added {
		t.Fatalf("same intrinsic lead and exact pair = (%v, %v), want added", added, err)
	}
	if !BenignCodegenWatchlistMatch(input.Symbol, "same body", "23F84", "23G71") {
		t.Fatal("proven pair not suppressed")
	}
	if BenignCodegenWatchlistMatch(input.Symbol, "same body", "23G71", "23H1") {
		t.Fatal("neighbor build pair suppressed")
	}
	other := input
	other.LeadID = "ipsw-cross-version-diff:ios:ipswxd-other"
	if added, err := RecordBenignCodegenFalsePositive(other); added || err == nil {
		t.Fatalf("different lead = (%v, %v), want correction refusal", added, err)
	}
}

// TestBenignCodegenSamePassSelfConflictPermitsSuppression pins the fix for the
// variant-miss-fix / observe self-conflict: a benign-codegen-false-negative
// correction written by variant-miss-fix in the same pass must not block a
// later killed-fp observe from teaching the suppressor for the same lead.
func TestBenignCodegenSamePassSelfConflictPermitsSuppression(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	lead := LeadRef{ID: "ipswxd-self-conflict", TargetFunction: "_PhantomChurn"}
	if _, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead: lead, Class: MissClassBenignCodegenFalseNegative,
		Details: "same-pass correction", AddedBy: "test",
	}); err != nil {
		t.Fatal(err)
	}

	// No old/new builds are supplied by the observe path in this scenario.
	input := BenignCodegenPatternInput{LeadID: lead.ID, Symbol: lead.TargetFunction, Why: "killed-fp same pass"}
	added, err := RecordBenignCodegenFalsePositive(input)
	if err != nil || !added {
		t.Fatalf("same-pass self-conflict must permit suppression, got (%v, %v)", added, err)
	}
	if !BenignCodegenWatchlistMatch(lead.TargetFunction, "any") {
		t.Fatal("suppressor did not learn from same-pass disproof")
	}

	// A stale correction from a previous pass must still block.
	root := missFixDataRoot()
	wl, err := loadClassifierCorrectionWatchlist(root)
	if err != nil {
		t.Fatal(err)
	}
	for i := range wl.Corrections {
		wl.Corrections[i].AddedUnix -= 2 * benignCodegenSelfConflictWindowSec
	}
	if err := saveClassifierCorrectionWatchlist(root, wl); err != nil {
		t.Fatal(err)
	}
	if added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{LeadID: "ipswxd-other", Symbol: lead.TargetFunction}); added || err == nil {
		t.Fatalf("stale cross-pass correction must block suppression, got (%v, %v)", added, err)
	}
}

func TestBenignCorrectionOnlySuppressesProvenPair(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())
	root := missFixDataRoot()
	if err := saveClassifierCorrectionWatchlist(root, &ClassifierCorrectionWatchlist{Corrections: []ClassifierCorrectionEntry{{
		Symbol: "_PrefetchDNS", Kind: "benign-phantom",
	}}}); err != nil {
		t.Fatal(err)
	}
	if added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: "_PrefetchDNS"}); added || err == nil {
		t.Fatalf("unscoped benign correction = (%v, %v), want refusal", added, err)
	}
	if added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{Symbol: "_PrefetchDNS", OldBuild: "25G76"}); added || err == nil {
		t.Fatalf("one-sided pair = (%v, %v), want refusal", added, err)
	}
	added, err := RecordBenignCodegenFalsePositive(BenignCodegenPatternInput{
		Symbol: "_PrefetchDNS", OldBuild: "25G76", NewBuild: "26A5388g",
	})
	if err != nil || !added {
		t.Fatalf("exact pair = (%v, %v), want added", added, err)
	}
	if !BenignCodegenWatchlistMatch("_PrefetchDNS", "same body", "25G76", "26A5388g") {
		t.Fatal("proven pair not suppressed")
	}
	if !BenignCodegenWatchlistMatch("_PrefetchDNS", "same body", "26.6.1 (25G76)", "27.0 (26A5388g)") {
		t.Fatal("version labels did not resolve to the exact build pair")
	}
	if BenignCodegenWatchlistMatch("_PrefetchDNS", "changed body", "26A5388g", "26A5425a") || BenignCodegenWatchlistMatch("_PrefetchDNS", "same body") {
		t.Fatal("unproven pair suppressed")
	}
}
