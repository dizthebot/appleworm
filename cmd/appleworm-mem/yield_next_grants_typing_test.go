package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// A reached primitive the finishing lane re-leases every cycle must, when its typed GRANT position
// is unknown, carry a work order that demands recording the typed -grants -- otherwise conversion
// never makes it composable and it rots as chain fuel forever (the loop must close this itself,
// not an operator typing positions by hand). 2026-12-22.
func TestFinishingLaneWorkOrderDemandsTypedGrantWhenUnknown(t *testing.T) {
	grantsUnknown := learning.Escalation{
		LeadKey:   "nfs-cbseq-grants-probe",
		Surface:   "NFSv4.1 back-channel callback",
		Stage:     learning.StagePrimitive,
		Status:    learning.StatusOpen,
		Primitive: "slotid-indexed OOB write",
		Boundary:  "remote-network -> kernel",
		Requires:  learning.PositionRemoteNetwork, // grants intentionally empty => unknown
	}
	it := finishingLaneItem(finishingLaneCandidate{esc: grantsUnknown, key: grantsUnknown.LeadKey}, DiscoveryBacklogState{}, yieldNextOptions{})
	blob := strings.ToLower(it.Why + " " + it.RequiredArtifact)
	if !strings.Contains(blob, "-grants") {
		t.Fatalf("grants=unknown primitive must get a work order demanding `observe -grants`, got Why=%q RequiredArtifact=%q", it.Why, it.RequiredArtifact)
	}

	// Negative control: a primitive with a typed grant must NOT carry the grants-typing nag.
	known := grantsUnknown
	known.Grants = learning.PositionKernel
	it2 := finishingLaneItem(finishingLaneCandidate{esc: known, key: known.LeadKey}, DiscoveryBacklogState{}, yieldNextOptions{})
	if strings.Contains(strings.ToLower(it2.Why), "grant position untyped") {
		t.Fatalf("a primitive with a typed grant must not carry the grants-typing nag, got Why=%q", it2.Why)
	}
}
