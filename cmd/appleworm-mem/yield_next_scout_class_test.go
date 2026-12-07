package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestResearchCueCoverageClassIsAdmissible(t *testing.T) {
	cues := []intelligence.ResearchIntelCue{
		{ID: "iogpu-x", BugClass: "kernel-memory-corruption", Component: "IOGPUFamily"},
		{ID: "xpc-x", BugClass: "xpc-lifetime-confusion", Component: "launchd XPC"},
		{ID: "beta-lockdown-bounty-multiplier-differential-lane", BugClass: "bounty-multiplier-differential", Title: "Lockdown Mode sandbox escape differential"},
	}
	for _, cue := range cues {
		got := researchCueCoverageClass(cue)
		if learning.AdmissibleCoverageClass(got) != got || got == "" {
			t.Fatalf("cue %s emitted inadmissible -class %q", cue.ID, got)
		}
	}
	// Opposite edge: a valid class must not be rewritten.
	if got := researchCueCoverageClass(cues[0]); got != "kernel-memory-corruption" {
		t.Fatalf("valid class rewritten to %q", got)
	}
	// Must-still-fail edge: an unmappable cue keeps its raw class so observe reports typed invalid-class.
	raw := intelligence.ResearchIntelCue{ID: "zz", BugClass: "bounty-multiplier-differential"}
	if got := researchCueCoverageClass(raw); got != "bounty-multiplier-differential" {
		t.Fatalf("unmappable cue invented class %q", got)
	}
}

func TestSkillCoverageClassIsAdmissible(t *testing.T) {
	for _, skill := range []string{"xpc-lifetime-confusion", "image-codec-overflow", "sandbox-tcc-bypass", "hardware-accelerator-kext"} {
		got := skillCoverageClass(skill, "AppleAVE2 kext iokit external method")
		if got == "" || learning.AdmissibleCoverageClass(got) != got {
			t.Fatalf("skill %s emitted inadmissible -class %q", skill, got)
		}
	}
	if got := skillCoverageClass("lifetime-uaf", "x"); got != "lifetime-uaf" {
		t.Fatalf("valid class rewritten to %q", got)
	}
}
