package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// A same-lead meta-evolve observation (quarantined/none/retry-later) written one
// second after a reachability-wall pivot must not un-park the lead.
func TestReachableParserAwaitingNewAnchorSurvivesMetaEvolveObservation(t *testing.T) {
	wall := learning.FeedbackRecord{Unix: 100, Kind: "observation", Lead: "L", Outcome: "rejected", FailureClass: "reachability-wall", NextAction: "pivot"}
	meta := learning.FeedbackRecord{Unix: 101, Kind: "observation", Lead: "L", Outcome: "quarantined", FailureClass: "none", NextAction: "retry-later"}
	if !reachableParserHotTargetAwaitingNewAnchor("L", []learning.FeedbackRecord{wall, meta}) {
		t.Fatal("meta-evolve observation un-parked a walled lead")
	}
	// opposite edge: a real progress observation after the wall must un-park.
	prog := learning.FeedbackRecord{Unix: 102, Kind: "observation", Lead: "L", Outcome: "crashed", FailureClass: "none", NextAction: "extend", ResourceDelta: true}
	if reachableParserHotTargetAwaitingNewAnchor("L", []learning.FeedbackRecord{wall, meta, prog}) {
		t.Fatal("progress observation did not un-park")
	}
}
