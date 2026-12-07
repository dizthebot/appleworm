package variantdiff

import (
	"strings"
	"testing"
)

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

// A guard present in N-1 and absent from N must surface as a removal. The added-side
// helper is asserted alongside it because the whole defect this covers was that only
// the added direction existed, so a pure removal produced no sites at all.
func TestRemovedIPSWGuardSitesMirrorsAddedDirection(t *testing.T) {
	oldSites := []ipswGuardSite{
		{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"},
		{Pattern: "overflow-high-half", Signature: "overflow-high-half:umulh-x8"},
	}
	newSites := []ipswGuardSite{
		{Pattern: "overflow-high-half", Signature: "overflow-high-half:umulh-x8"},
	}

	removed := removedIPSWGuardSites(oldSites, newSites)
	if len(removed) != 1 || removed[0].Pattern != "bounds-branch" {
		t.Fatalf("expected the bounds-branch site to be reported removed, got %+v", removed)
	}
	if added := addedIPSWGuardSites(oldSites, newSites); len(added) != 0 {
		t.Fatalf("expected no added sites for a pure removal, got %+v", added)
	}
}

func TestDetectIPSWCompareBranchGuardSitesCanonicalizesEquivalentConditions(t *testing.T) {
	oldSites := detectIPSWGuardSites("cmp x8, #0x1\nb.ls 0x100")
	newSites := detectIPSWGuardSites("cmp x9, #0x2\nb.lo 0x200")
	if added := addedIPSWGuardSites(oldSites, newSites); len(added) != 0 {
		t.Fatalf("x <= 1 and x < 2 are the same guard and must not be reported added, got %+v", added)
	}

	differentThreshold := detectIPSWGuardSites("cmp x9, #0x3\nb.lo 0x200")
	if added := addedIPSWGuardSites(oldSites, differentThreshold); len(added) != 1 {
		t.Fatalf("x <= 1 and x < 3 are different guards and must remain distinguishable, got %+v", added)
	}
}

func TestRealRemovedIPSWGuardPatternsRejectsSizeExact(t *testing.T) {
	removedSites := []ipswGuardSite{{Pattern: "size-exact", Signature: "size-exact:cmp-w0-#4|b.eq"}}
	oldCounts := map[string]int{"size-exact": 2}
	newCounts := map[string]int{"size-exact": 1}

	if got := realRemovedIPSWGuardPatterns(removedSites, oldCounts, newCounts); len(got) != 0 {
		t.Fatalf("size-exact equality dispatch must never count as a removed memory-safety guard, got %v", got)
	}
}

// A guard recompiled with different registers changes its site signature without
// disappearing. Only a drop in the whole-body pattern count proves a real loss.
func TestRealRemovedIPSWGuardPatternsRequiresCountDrop(t *testing.T) {
	removedSites := []ipswGuardSite{{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"}}
	relocated := realRemovedIPSWGuardPatterns(removedSites,
		map[string]int{"bounds-branch": 3},
		map[string]int{"bounds-branch": 3})
	if len(relocated) != 0 {
		t.Fatalf("a relocated guard with an unchanged body count must not report as removed, got %v", relocated)
	}

	lost := realRemovedIPSWGuardPatterns(removedSites,
		map[string]int{"bounds-branch": 3},
		map[string]int{"bounds-branch": 2})
	if len(lost) != 1 || lost[0] != "bounds-branch" {
		t.Fatalf("a count-confirmed loss must report as removed, got %v", lost)
	}
}

func TestRefineTagsCountConfirmedRemovalAsGuardRemoved(t *testing.T) {
	lead := LeadRef{Confidence: 0.5, Rank: 0.5}
	ctx := ipswGuardContext{
		Removed:            []string{"bounds-branch"},
		RemovedGuardSites:  []ipswGuardSite{{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"}},
		RemovedGuardDisasm: "cmp w8, w9\nb.hi loc_100",
	}

	got := refineChangedIPSWLeadWithDisassembly(lead, ctx)

	if !hasTag(got.Tags, "guard-removed") {
		t.Fatalf("expected the guard-removed tag, got %v", got.Tags)
	}
	// A pure removal has no added sites, so the added-guard path demotes it to
	// branch-changed first. The removal verdict has to win that ordering.
	if hasTag(got.Tags, "branch-changed") {
		t.Fatalf("a removal must not stay labelled branch-changed, got %v", got.Tags)
	}
	if got.Rank <= lead.Rank {
		t.Fatalf("a removed mitigation must be promoted, not penalised: rank %v -> %v", lead.Rank, got.Rank)
	}
	if got.Metadata["removed_guard_patterns"] != "bounds-branch" {
		t.Fatalf("expected removed_guard_patterns metadata, got %q", got.Metadata["removed_guard_patterns"])
	}
	if !strings.Contains(got.Evidence, "removed_guard_disasm") {
		t.Fatalf("expected the removed-guard disassembly in the evidence, got %q", got.Evidence)
	}
}

// A scorer must not trust a contradictory producer context. A pattern that is
// still present anywhere in N is not a removed guard, even if a site-level
// differ reported one vanished spelling.
func TestRefineRejectsRemovedGuardPatternStillPresentInNewBody(t *testing.T) {
	lead := LeadRef{Confidence: 0.5, Rank: 0.5}
	ctx := ipswGuardContext{
		OldPatterns:        []string{"bounds-branch", "size-exact"},
		NewPatterns:        []string{"bounds-branch", "size-exact"},
		Removed:            []string{"bounds-branch"},
		RemovedGuardSites:  []ipswGuardSite{{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"}},
		RemovedGuardDisasm: "cmp w8, w9\nb.hi loc_100",
	}

	got := refineChangedIPSWLeadWithDisassembly(lead, ctx)

	if hasTag(got.Tags, "guard-removed") {
		t.Fatalf("a guard family still present in N must not be tagged removed, got %v", got.Tags)
	}
	if got.Metadata["removed_guard_patterns"] != "" {
		t.Fatalf("contradictory removal metadata must be absent, got %q", got.Metadata["removed_guard_patterns"])
	}
	if got.Rank > lead.Rank {
		t.Fatalf("contradictory removal must not receive a rank boost: %v -> %v", lead.Rank, got.Rank)
	}
}

// The compiler lowering a jump table back to a comparison chain drops a cmp/b.hi that
// was only required codegen. Nothing was un-protected, so it must not read as REVERSED.
func TestRefineSuppressesJumpTableLoweringRemoval(t *testing.T) {
	lead := LeadRef{Confidence: 0.5, Rank: 0.5}
	ctx := ipswGuardContext{
		Removed:                  []string{"bounds-branch"},
		RemovedGuardSites:        []ipswGuardSite{{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"}},
		JumpTableLoweringRemoval: true,
	}

	got := refineChangedIPSWLeadWithDisassembly(lead, ctx)

	if hasTag(got.Tags, "guard-removed") {
		t.Fatalf("if-chain lowering must not be tagged guard-removed, got %v", got.Tags)
	}
}

// A hypothesis a prior cycle disproved against exact bytes must be demoted and
// must carry that disproof, so no later cycle re-derives the same verdict.
func TestRefineDemotesSemanticFalsePositiveWatchlistLead(t *testing.T) {
	lead := LeadRef{Confidence: 0.5, Rank: 0.5}
	ctx := ipswGuardContext{
		Added:                          []string{"bounds-branch"},
		AddedGuardSites:                []ipswGuardSite{{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"}},
		WatchlistSemanticFalsePositive: true,
		SemanticFalsePositiveLeadID:    "ipswxd-27de86554c3c0089",
		SemanticFalsePositiveWhy:       "clamp pre-exists in N-1",
	}

	got := refineChangedIPSWLeadWithDisassembly(lead, ctx)

	if !hasTag(got.Tags, "semantic-false-positive-watchlist") {
		t.Fatalf("expected the semantic-false-positive-watchlist tag, got %v", got.Tags)
	}
	if got.Rank >= lead.Rank {
		t.Fatalf("a disproved hypothesis must be demoted: rank %v -> %v", lead.Rank, got.Rank)
	}
	if got.Metadata["semantic_false_positive_lead_id"] != "ipswxd-27de86554c3c0089" {
		t.Fatalf("expected the prior lead id in metadata, got %q", got.Metadata["semantic_false_positive_lead_id"])
	}
	if !strings.Contains(got.Evidence, "clamp pre-exists in N-1") {
		t.Fatalf("expected the prior disproof in the evidence, got %q", got.Evidence)
	}
}

// Opposite edge: an unwatchlisted added guard keeps its promotion. The ledger
// must never demote a live hypothesis.
func TestRefineKeepsUnwatchlistedAddedGuardPromoted(t *testing.T) {
	lead := LeadRef{Confidence: 0.5, Rank: 0.5}
	ctx := ipswGuardContext{
		Added:           []string{"bounds-branch"},
		AddedGuardSites: []ipswGuardSite{{Pattern: "bounds-branch", Signature: "bounds-branch:cmp-w8-w9|b.hi"}},
	}

	got := refineChangedIPSWLeadWithDisassembly(lead, ctx)

	if hasTag(got.Tags, "semantic-false-positive-watchlist") {
		t.Fatalf("an unwatchlisted lead must not be tagged as disproved, got %v", got.Tags)
	}
	if got.Rank <= lead.Rank {
		t.Fatalf("a live added-guard lead must stay promoted: rank %v -> %v", lead.Rank, got.Rank)
	}
}
