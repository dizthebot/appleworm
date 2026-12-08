package learning

import "testing"

// A proven boundary (the privileged victim ingested attacker input across the boundary and
// responded) with NO primitive yet must be recorded as a persistent StageBoundary escalation, so
// the finishing lane can drive its un-hunted angles to a primitive instead of the lead rotting as a
// prose memory note (the srvsvc uid-501->root case: NetrShareEnum returned 3 from root, parsers
// hardened, no escalation row ever created).

func TestHoldWithProvenBoundaryOpensStageBoundaryEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{
		Outcome:  "hold",
		Lead:     "srvsvc-uid501-root",
		Surface:  "rpcsvchost SRVSVC DCE/RPC",
		Boundary: "uid-501 -> root rpcsvchost over 0666 ncacn socket",
		Evidence: "NetrShareEnum returned 3 shares from root",
		Note:     "reachability oracle fired; NDR parsers hardened on simple field games",
	})
	open := ListEscalations("open")
	if len(open) != 1 {
		t.Fatalf("a proven boundary with no primitive must open exactly one escalation, got %d", len(open))
	}
	if open[0].Stage != StageBoundary {
		t.Fatalf("proven-boundary escalation must be StageBoundary, got %q", open[0].Stage)
	}
	if open[0].Boundary == "" {
		t.Fatalf("StageBoundary escalation must carry the typed Boundary")
	}
}

func TestHoldWithNeitherPrimitiveNorBoundaryOpensNoEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{
		Outcome: "hold",
		Lead:    "nothing-reached",
		Surface: "some parser",
		Note:    "stared at the disassembly, reached nothing",
	})
	if n := len(ListEscalations("open")); n != 0 {
		t.Fatalf("a hold with no typed primitive or boundary must open no escalation, got %d", n)
	}
}

func TestPreTargetBlockedBoundaryOpensNoEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{
		Outcome:             "hold",
		Lead:                "blocked-before-target",
		Surface:             "daemon",
		Boundary:            "uid-501 -> root",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
		Note:                "could not even connect; prerequisite missing",
	})
	if n := len(ListEscalations("open")); n != 0 {
		t.Fatalf("a boundary claimed on a pre-target-blocked attempt is not proven; must open no escalation, got %d", n)
	}
}

func TestPrimitiveStillWinsOverBoundary(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{
		Outcome:   "hold",
		Lead:      "primitive-and-boundary",
		Surface:   "parser",
		Boundary:  "uid-501 -> root",
		Primitive: "oob-read length-trust",
		Evidence:  "/tmp/ev.txt",
		Note:      "primitive reached",
	})
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StagePrimitive {
		t.Fatalf("a reached primitive must stay StagePrimitive even with a boundary set, got %+v", open)
	}
}
