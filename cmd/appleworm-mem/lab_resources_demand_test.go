package main

import "testing"

func TestLabResourceDemandJSONCountsAsOneMode(t *testing.T) {
	if got := labResourceModeCount(false, false, true); got != 1 {
		t.Fatalf("demand plus JSON mode count = %d, want 1", got)
	}
}

func TestLabResourceDemandConflictingModeIsRejected(t *testing.T) {
	if got := labResourceModeCount(false, true, true); got != 2 {
		t.Fatalf("demand plus inventory mode count = %d, want 2", got)
	}
}
