package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func composeFixture(id string, strict bool) learning.ChainCandidate {
	return learning.ChainCandidate{ID: id, ComposableNow: strict, Impact: learning.ImpactKernelRCEPAC, ProvenRank: 6, ProvenTier: "S", EV: 3, ProbProduct: 0.5,
		Start: learning.PositionAppSandbox, End: learning.PositionKernel,
		Links: []learning.ChainLink{{ChainNode: learning.ChainNode{LeadKey: "a", Surface: "sa"}}, {ChainNode: learning.ChainNode{LeadKey: "b", Surface: "sb"}}}}
}

func TestChainComposeLeasesOnlyStrictChainsWithCapAndDecay(t *testing.T) {
	strict := composeFixture("a > b", true)
	loose := composeFixture("c > d", false)
	capped := composeFixture("e > f", true)
	capped.RungCapped = true
	store := learning.ChainCandidateStore{UpdatedUnix: 1000, Candidates: []learning.ChainCandidate{strict, loose, capped, strict}}
	load := func() (learning.ChainCandidateStore, bool) { return store, true }

	items := chainComposeItems(load, 1100, nil)
	if len(items) != 1 || items[0].Kind != yieldQueueKindChainCompose || items[0].LeadKey != "chain-compose:a-b" {
		t.Fatalf("exactly one deduped strict chain expected: %+v", items)
	}
	for _, want := range []string{"ONE end-to-end chained PoC", "Gate 0 distinct-victim artifact", "-grant-capability"} {
		if !strings.Contains(items[0].Why+items[0].RequiredArtifact, want) && !strings.Contains(strings.ToLower(items[0].Why+items[0].RequiredArtifact), strings.ToLower(want)) {
			t.Fatalf("lease task text must carry %q: %+v", want, items[0])
		}
	}
	base := items[0].Priority
	rec := func(n int) []learning.FeedbackRecord {
		var r []learning.FeedbackRecord
		for i := 0; i < n; i++ {
			r = append(r, learning.FeedbackRecord{Kind: "action", Lead: "chain-compose:a-b"})
		}
		return r
	}
	if got := chainComposeItems(load, 1100, rec(1)); len(got) != 1 || got[0].Priority != base-chainComposeDecay {
		t.Fatalf("one attempt must decay priority by %d: %+v", chainComposeDecay, got)
	}
	if got := chainComposeItems(load, 1100, rec(chainComposeMaxAttempts)); len(got) != 0 {
		t.Fatalf("attempt cap reached: chain must stop being offered: %+v", got)
	}
	if got := chainComposeItems(load, 1000+chainComposeMaxAgeSec+1, nil); len(got) != 0 {
		t.Fatalf("stale candidate store must feed nothing: %+v", got)
	}
	if got := chainComposeItems(func() (learning.ChainCandidateStore, bool) { return learning.ChainCandidateStore{}, false }, 1100, nil); len(got) != 0 {
		t.Fatalf("missing store must feed nothing: %+v", got)
	}
}

func TestObserveCapabilityFlagValidation(t *testing.T) {
	if msg := validateObserveCapabilityFlags("file-write", "code-exec"); msg != "" {
		t.Fatalf("valid values rejected: %s", msg)
	}
	if msg := validateObserveCapabilityFlags("", ""); msg != "" {
		t.Fatalf("empty must be valid: %s", msg)
	}
	if msg := validateObserveCapabilityFlags("root-shell", ""); !strings.Contains(msg, "-grant-capability") || !strings.Contains(msg, "file-write") {
		t.Fatalf("invalid value must name the flag and the vocabulary: %q", msg)
	}
}
