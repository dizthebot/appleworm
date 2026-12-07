package learning

import "testing"

func TestSymbolCensusRequiresBuildAndVerdict(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := RecordSymbolCensus(SymbolCensusRecord{Symbol: "s", Verdict: "const-false"}); err == nil {
		t.Fatal("a census row with no build must be rejected")
	}
	if _, err := RecordSymbolCensus(SymbolCensusRecord{Symbol: "s", Build: "26A434", Verdict: "mushy"}); err == nil {
		t.Fatal("an invalid verdict must be rejected")
	}
}

func TestSymbolEnabledAnywhereIsReopenTrigger(t *testing.T) {
	SetDataRoot(t.TempDir())
	sym := "__ZN14AGXAccelerator17isHWDSIDAvailableEh"
	// const-false across the lineup -> no re-open
	for _, b := range []struct{ build, gpu string }{{"26A434", "AGXG14X"}, {"26A434", "AGXG17X"}, {"26A434", "AGXG15G"}} {
		if _, err := RecordSymbolCensus(SymbolCensusRecord{Symbol: sym, Build: b.build, GPUFamily: b.gpu, Verdict: SymbolVerdictConstFalse}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	if live, _ := SymbolEnabledAnywhere(sym); live {
		t.Fatal("all const-false must NOT trigger re-open")
	}
	// a future build flips it non-const -> re-open fires
	if _, err := RecordSymbolCensus(SymbolCensusRecord{Symbol: sym, Build: "27B5xxx", GPUFamily: "AGXG18X", Verdict: SymbolVerdictNonConst}); err != nil {
		t.Fatalf("record: %v", err)
	}
	live, rows := SymbolEnabledAnywhere(sym)
	if !live || len(rows) != 1 {
		t.Fatalf("a non-const verdict must trigger re-open, got live=%v rows=%d", live, len(rows))
	}
}

func TestSymbolCensusCoverageDetectsUnprobedBuild(t *testing.T) {
	SetDataRoot(t.TempDir())
	sym := "sym"
	_, _ = RecordSymbolCensus(SymbolCensusRecord{Symbol: sym, Build: "26A434", Verdict: SymbolVerdictConstFalse})
	if covered, _ := SymbolCensusCoverage(sym, "26A434"); !covered {
		t.Fatal("recorded build must read as covered")
	}
	if covered, _ := SymbolCensusCoverage(sym, "27A999"); covered {
		t.Fatal("an unprobed new build must read as NOT covered (needs re-probe)")
	}
}

func TestSymbolCensusReopenSymbolsOnlyLiveOnes(t *testing.T) {
	SetDataRoot(t.TempDir())
	_, _ = RecordSymbolCensus(SymbolCensusRecord{Symbol: "dead", Build: "26A434", Verdict: SymbolVerdictConstFalse})
	_, _ = RecordSymbolCensus(SymbolCensusRecord{Symbol: "live", Build: "27B1", Verdict: SymbolVerdictNonConst})
	got := SymbolCensusReopenSymbols()
	if len(got) != 1 || got[0] != "live" {
		t.Fatalf("only non-const-false symbols are re-open triggers, got %v", got)
	}
}
