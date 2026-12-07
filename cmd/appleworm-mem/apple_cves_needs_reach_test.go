package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestAppleCVEMarkDiffedAcceptsNeedsReachSubstatus(t *testing.T) {
	substatus, reason, err := appleCVEMarkContextOverrideForStatus("diffed", "work/leads/kernel-leaf-audit.md", appleCVEMarkStatusContextOverride{
		Substatus: intelligence.AppleCVESubstatusNeedsReach,
	}, nil)
	if err != nil {
		t.Fatalf("diffed/needs-reach mark rejected: %v", err)
	}
	if substatus != intelligence.AppleCVESubstatusNeedsReach {
		t.Fatalf("substatus=%q, want %q", substatus, intelligence.AppleCVESubstatusNeedsReach)
	}
	if reason != "variant diff leaf attributed; runtime reachability unresolved" {
		t.Fatalf("reason=%q", reason)
	}
}
