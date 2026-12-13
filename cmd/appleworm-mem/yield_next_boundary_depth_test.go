package main

import (
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// A PROVEN boundary with no primitive yet (StageBoundary) must be a first-class finishing-lane
// target — persisted and driven to a primitive by enumerating the victim's un-hunted angles —
// instead of dropping to breadth scoring and being abandoned (the srvsvc uid-501->root case).

func TestFinishingLaneStageEligibleAdmitsProvenBoundary(t *testing.T) {
	if !finishingLaneStageEligible(learning.Escalation{Stage: learning.StageBoundary, Boundary: "uid-501 -> root rpcsvchost"}) {
		t.Fatal("a StageBoundary row with a proven boundary must be finishing-lane eligible")
	}
	if finishingLaneStageEligible(learning.Escalation{Stage: learning.StageBoundary}) {
		t.Fatal("a StageBoundary row with no boundary must not be eligible")
	}
}

func boundaryEscalation(lead string, mutate ...func(*learning.Escalation)) learning.Escalation {
	e := flEscalation(lead, func(e *learning.Escalation) {
		e.Stage = learning.StageBoundary
		e.Primitive = ""
		e.ComponentClass = ""
		e.Boundary = "uid-501 -> root rpcsvchost over 0666 ncacn socket"
		e.NextMutation = "enumerate the victim's un-hunted RPC/parser leafs; reach a primitive on one"
	})
	for _, m := range mutate {
		m(&e)
	}
	return e
}

func TestFinishingLaneSurfacesProvenBoundary(t *testing.T) {
	flFixture(t)
	items := yieldNextFromFinishingLane(flOpts([]learning.Escalation{boundaryEscalation("srvsvc-uid501-root")}))
	if len(items) != 1 {
		t.Fatalf("a proven-boundary depth target must be surfaced by the finishing lane, got %d rows", len(items))
	}
	if !items[0].FinishMe {
		t.Fatalf("a proven-boundary row must be a finish-me (conversion-pressure) row: %+v", items[0])
	}
}

func TestProvenBoundaryContractNamesAngleEnumeration(t *testing.T) {
	flFixture(t)
	items := yieldNextFromFinishingLane(flOpts([]learning.Escalation{boundaryEscalation("srvsvc-uid501-root")}))
	if len(items) != 1 {
		t.Fatalf("want 1 boundary row, got %d", len(items))
	}
	it := items[0]
	// The boundary rung's required artifact is a REACHED PRIMITIVE on one of the victim's un-hunted
	// angles — not a distinct-victim Gate-0 artifact (that is the next rung up, for a primitive).
	blob := strings.ToLower(it.RequiredArtifact + " " + it.Why)
	if !strings.Contains(blob, "primitive") || !strings.Contains(blob, "angle") {
		t.Fatalf("boundary row must tee up angle-enumeration to a primitive, got RequiredArtifact=%q Why=%q", it.RequiredArtifact, it.Why)
	}
	if it.ConversionContract == nil || !strings.Contains(strings.ToLower(it.ConversionContract.TrustedField), "angle") {
		t.Fatalf("boundary row's conversion contract must direct the hunter to enumerate un-hunted angles, got %+v", it.ConversionContract)
	}
}

func TestBacklogCountsBoundaryStageAndSizesLane(t *testing.T) {
	now := time.Now()
	st := DiscoveryBacklogFromEscalations([]learning.Escalation{
		{Stage: learning.StageBoundary, Boundary: "uid-501 -> root", Status: learning.StatusOpen},
		{Stage: learning.StageBoundary, Boundary: "sandbox -> daemon", Status: learning.StatusOpen},
	}, 0, now)
	if st.Boundary != 2 {
		t.Fatalf("backlog must count StageBoundary leads, got Boundary=%d", st.Boundary)
	}
	if st.FinishingLaneRows() <= 0 {
		t.Fatalf("a queue of only proven-boundary leads must still size the finishing lane > 0, got %d", st.FinishingLaneRows())
	}
}

func TestProvenBoundarySupersedesChainAdmissionNode(t *testing.T) {
	node := chainNode{LeadKey: "srvsvc-uid501-root", Stage: "admission"}
	open := []learning.Escalation{{LeadKey: "srvsvc-uid501-root", Stage: learning.StageBoundary, Boundary: "uid-501 -> root", Status: learning.StatusOpen}}
	if !chainAdmissionSupersededByEscalation(node, open) {
		t.Fatal("a proven-boundary escalation must supersede its chain reachability-admission node")
	}
}

func TestFinishingLaneSkipsHardwareSynthesisResourceBlocker(t *testing.T) {
	flFixture(t)
	blocked := flEscalation("hardware-synthesis:gui-session")
	if got := yieldNextFromFinishingLane(flOpts([]learning.Escalation{blocked})); len(got) != 0 {
		t.Fatalf("resource blocker with a typed primitive must not be leased as a finishing-lane conversion, got %d", len(got))
	}
	// opposite edge: a normal reached primitive is still surfaced.
	if got := yieldNextFromFinishingLane(flOpts([]learning.Escalation{flEscalation("real-lead")})); len(got) != 1 {
		t.Fatalf("ordinary primitive lead must still surface, got %d", len(got))
	}
}
