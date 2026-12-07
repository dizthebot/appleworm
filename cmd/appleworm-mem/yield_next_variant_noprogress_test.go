package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// npObs is a test helper for a no-progress-gate observation record.
func npObs(unix int64, lead, outcome string) learning.FeedbackRecord {
	return learning.FeedbackRecord{Unix: unix, Kind: "observation", Lead: lead, Outcome: outcome}
}

// TestAppleCVERepeatedMethodNoProgressDemotes covers the variant lead that keeps
// reaching the target and ending no-crash with next_action=modify. The explicit
// pivot/stale-evidence branch never fires for it, so the consecutive-no-progress
// counter must de-rank it (graduated priority penalty for sibling airtime) while
// leaving it admissible so a newly derivable recipe/axis/resource can requeue it.
func TestAppleCVERepeatedMethodNoProgressDemotes(t *testing.T) {
	const lead = "apple-cve-cve-2026-43719-macos-27-smb"

	one := []learning.FeedbackRecord{npObs(10, lead, "parsed")}
	item1 := yieldNextItem{Kind: "variant-mutation", LeadKey: lead, Priority: 187}
	applyAppleCVERepeatedMethodPivotGate(&item1, one)
	if item1.Priority != 187-45 {
		t.Fatalf("one no-progress attempt must demote by 45, got %d", item1.Priority)
	}

	// Many no-progress attempts: penalty saturates at the 3x cap but the lead stays
	// admissible (no parking) so the requeue-on-new-axis logic still governs.
	many := []learning.FeedbackRecord{
		npObs(10, lead, "parsed"), npObs(11, lead, "parsed"), npObs(12, lead, "parsed"),
		npObs(13, lead, "hold"), npObs(14, lead, "parsed"), npObs(15, lead, "rejected"),
		npObs(16, lead, "parsed"),
	}
	item := yieldNextItem{Kind: "variant-mutation", LeadKey: lead, Priority: 187}
	applyAppleCVERepeatedMethodPivotGate(&item, many)
	if item.Priority != 187-135 {
		t.Fatalf("saturated no-progress run must demote by 135 (45*3 cap), got %d", item.Priority)
	}
	if item.BlockerClass == "method-rotation" {
		t.Fatalf("no-progress count must NOT park the lead (parking is owned by explicit signals): %+v", item)
	}
	if !appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: "variant-mutation", LeadKey: lead}, many) {
		t.Fatalf("de-ranked lead must remain admissible so a new axis/recipe can requeue it")
	}
}

// TestAppleCVERepeatedMethodProgressResets proves the opposite edge: a real
// progress outcome (crashed) or a resource delta breaks the no-progress run so a
// genuinely advancing mutation campaign is never demoted.
func TestAppleCVERepeatedMethodProgressResets(t *testing.T) {
	const lead = "apple-cve-cve-2026-43719-macos-27-smb"

	crashed := []learning.FeedbackRecord{
		npObs(10, lead, "parsed"), npObs(11, lead, "parsed"), npObs(12, lead, "parsed"),
		npObs(13, lead, "crashed"),
	}
	item := yieldNextItem{Kind: "variant-mutation", LeadKey: lead, Priority: 187}
	applyAppleCVERepeatedMethodPivotGate(&item, crashed)
	if item.Priority != 187 {
		t.Fatalf("a progress outcome must reset the run and not demote, got %d", item.Priority)
	}

	delta := []learning.FeedbackRecord{
		npObs(10, lead, "parsed"), npObs(11, lead, "parsed"), npObs(12, lead, "parsed"),
		{Unix: 13, Kind: "observation", Lead: lead, Outcome: "parsed", ResourceDelta: true},
	}
	ditem := yieldNextItem{Kind: "variant-mutation", LeadKey: lead, Priority: 187}
	applyAppleCVERepeatedMethodPivotGate(&ditem, delta)
	if ditem.Priority != 187 {
		t.Fatalf("a resource delta must short-circuit the gate and not demote, got %d", ditem.Priority)
	}
}

// TestAppleCVERepeatedMethodExplicitPivotStillParks is the regression guard: the
// explicit pivot signal must still park the lead (the no-progress de-rank path
// must not weaken the pre-existing method-rotation behavior).
func TestAppleCVERepeatedMethodExplicitPivotStillParks(t *testing.T) {
	const lead = "apple-cve-cve-2026-43719-macos-27-smb"
	records := []learning.FeedbackRecord{
		{Unix: 10, Kind: "observation", Lead: lead, Outcome: "hold", NextAction: "pivot", OracleResult: "needs a new boundary"},
	}
	item := yieldNextItem{Kind: "variant-mutation", LeadKey: lead, Priority: 187}
	applyAppleCVERepeatedMethodPivotGate(&item, records)
	if item.BlockerClass != "method-rotation" {
		t.Fatalf("explicit pivot must still park for method rotation: %+v", item)
	}
	if appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: "variant-mutation", LeadKey: lead}, records) {
		t.Fatalf("explicit-pivot lead must be inadmissible (parked)")
	}
}
