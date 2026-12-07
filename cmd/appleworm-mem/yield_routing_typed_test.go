package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

// The skill router joined TargetBinary, TargetFunction, Hypothesis and Tags into one lowercase
// blob, so a lead whose hypothesis merely mentioned another surface was routed to the wrong
// skill, and renaming a binary silently rerouted it. A declared route must win.
func TestVariantDiffLeadSkillPrefersTypedRoute(t *testing.T) {
	lead := variantdiff.Lead{
		TargetBinary:   "/System/Library/Frameworks/ImageIO.framework/ImageIO",
		TargetFunction: "_decodeJPEG",
		Hypothesis:     "image codec overflow reachable from a preview",
	}
	fallback := variantDiffLeadSkill(lead)
	if fallback == "" {
		t.Fatal("a lead with no declared skill must still route via the classifier")
	}
	lead.Skill = "network-daemon-parser"
	if got := variantDiffLeadSkill(lead); got != "network-daemon-parser" {
		t.Errorf("declared skill must win over wording: got %q", got)
	}
	lead.Skill = "   "
	if got := variantDiffLeadSkill(lead); got != fallback {
		t.Errorf("blank skill must fall back to the classifier: got %q want %q", got, fallback)
	}
}

// The payout ceiling was keyword-matched from advisory prose, so an incidental phrase in a
// description moved a CVE's ceiling.
func TestAppleCVERewardCeilingPrefersTypedValue(t *testing.T) {
	row := intelligence.AppleCVEMatrixRow{
		Category:    "code_execution",
		VulnClass:   "memory_corruption",
		Component:   "Kernel",
		Impact:      "An app may be able to execute arbitrary code with kernel privileges",
		Description: "A memory corruption issue was addressed",
	}
	fallback := appleCVERewardCeiling(row)
	if fallback <= 0 {
		t.Fatal("a row with no declared ceiling must still score via the classifier")
	}
	row.RewardCeiling = 25000
	if got := appleCVERewardCeiling(row); got != 25000 {
		t.Errorf("declared ceiling must win: got %d want 25000", got)
	}
	row.RewardCeiling = 0
	if got := appleCVERewardCeiling(row); got != fallback {
		t.Errorf("zero ceiling must fall back rather than score as zero: got %d want %d", got, fallback)
	}
}
