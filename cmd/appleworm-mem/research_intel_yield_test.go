package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// The payout scorer used to join every cue field into one lowercase blob and keyword-match it,
// so an incidental word anywhere in a cue moved its tier and renaming a component silently
// reclassified it. A declared tier must win; only cues predating the field fall back.
func TestResearchIntelBountyYieldPrefersTypedTier(t *testing.T) {
	// Wording that the classifier reads as S-tier.
	blobbySTier := intelligence.ResearchIntelCue{
		Title:     "0-click BlastDoor iMessage parser",
		Component: "BlastDoor",
	}
	if got := researchIntelBountyYield(blobbySTier); got.Tier != "S" {
		t.Errorf("no declared tier should fall back to the classifier: got %q want S", got.Tier)
	}

	declared := blobbySTier
	declared.YieldTier = "C"
	got := researchIntelBountyYield(declared)
	if got.Tier != "C" {
		t.Errorf("declared tier must win over wording: got %q want C", got.Tier)
	}
	if want := researchIntelTierScore("C"); got.Score != want {
		t.Errorf("score should follow the declared tier: got %d want %d", got.Score, want)
	}

	// An unrecognised value must not silently read as the lowest tier.
	bogus := blobbySTier
	bogus.YieldTier = "banana"
	if got := researchIntelBountyYield(bogus); got.Tier != "S" {
		t.Errorf("unknown tier must fall back to the classifier: got %q want S", got.Tier)
	}
}

func TestResearchIntelTierScoreOrdering(t *testing.T) {
	tiers := []string{"S", "A", "B", "C", "D"}
	last := 99
	for _, tier := range tiers {
		got := researchIntelTierScore(tier)
		if got >= last {
			t.Errorf("tier %s scored %d, expected strictly below %d", tier, got, last)
		}
		last = got
	}
	if researchIntelTierScore("unknown") != researchIntelTierScore("D") {
		t.Error("unknown tier should score as the lowest tier")
	}
}
