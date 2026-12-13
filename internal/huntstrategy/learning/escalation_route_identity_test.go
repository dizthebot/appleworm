package learning

import "testing"

func seedRouteEscalations(t *testing.T, rows ...Escalation) {
	t.Helper()
	withEscalationLock(func() {
		m := readEscalations()
		for _, e := range rows {
			m[e.LeadKey] = e
		}
		writeEscalations(m)
	})
}

func TestLeadRoutingIdentityStripsEveryRoutingPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"Reachable-Parser:X":                                 "reachable-parser:x",
		"yield:reachable-parser:x":                           "reachable-parser:x",
		"leak|lead:iconservices-oob":                         "iconservices-oob",
		"yield:leak|lead:leak|lead:yield:reachable-parser:x": "reachable-parser:x",
		"crash|quicklook|fn:foo":                             "crash|quicklook|fn:foo", // crash sigs carry no |lead: routing prefix
	} {
		if got := leadRoutingIdentity(in); got != want {
			t.Fatalf("leadRoutingIdentity(%q) = %q, want %q", in, got, want)
		}
	}
}

// Live 2026-12-13: cycle-19 leased yield:<SceneKit lead> and observed under the bare spelling; the
// current-build leaked outcome credited no escalation row at all.
func TestRouteEscalationCreditsTheTwinThisWorkerLeased(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Setenv("APPLEWORM_WORKER", "cycle-19")
	seedRouteEscalations(t,
		Escalation{LeadKey: "yield:reachable-parser:scenekit", Status: StatusOpen, Stage: StageArtifact, AttemptsSinceProgress: 2},
		Escalation{LeadKey: "leak|lead:yield:reachable-parser:scenekit", Status: StatusOpen, Stage: StageArtifact, AttemptsSinceProgress: 5},
	)
	if !LeaseLead("yield:reachable-parser:scenekit", "cycle-19", 1800) {
		t.Fatal("lease must be granted")
	}
	routeEscalation(AttemptResult{Lead: "reachable-parser:scenekit", Outcome: "hold"})
	m := readEscalations()
	if got := m["yield:reachable-parser:scenekit"].AttemptsSinceProgress; got != 3 {
		t.Fatalf("leased twin asp=%d, want 3 (credited)", got)
	}
	if got := m["leak|lead:yield:reachable-parser:scenekit"].AttemptsSinceProgress; got != 5 {
		t.Fatalf("unleased twin must not be credited: asp=%d", got)
	}
	if _, forked := m["reachable-parser:scenekit"]; forked {
		t.Fatal("routing must not fork a bare row")
	}
}

func TestRouteEscalationCreditsSoleFindingSignatureTwin(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Setenv("APPLEWORM_WORKER", "")
	key := "leak|lead:iconservicesagent-legacy-icns-element-length-oob-read"
	seedRouteEscalations(t, Escalation{LeadKey: key, Status: StatusOpen, Stage: StageFlag})
	routeEscalation(AttemptResult{Lead: "IconServicesAgent-legacy-icns-element-length-oob-read", Outcome: "rejected"})
	if got := readEscalations()[key].Attempts; got != 1 {
		t.Fatalf("finding-signature twin attempts=%d, want 1", got)
	}
}

func TestRouteEscalationExactRowAlwaysWins(t *testing.T) {
	SetDataRoot(t.TempDir())
	seedRouteEscalations(t,
		Escalation{LeadKey: "lead-a", Status: StatusWalled, Stage: StageArtifact},
		Escalation{LeadKey: "yield:lead-a", Status: StatusOpen, Stage: StageArtifact, AttemptsSinceProgress: 1},
	)
	routeEscalation(AttemptResult{Lead: "lead-a", Outcome: "hold"})
	m := readEscalations()
	if m["yield:lead-a"].AttemptsSinceProgress != 1 || m["lead-a"].Status != StatusWalled {
		t.Fatalf("an existing exact row keeps its own routing: %+v", m)
	}
}

func TestEscalationRouteKeyLeavesUnknownAndClosedTwinsAlone(t *testing.T) {
	SetDataRoot(t.TempDir())
	seedRouteEscalations(t,
		Escalation{LeadKey: "other", Status: StatusOpen},
		Escalation{LeadKey: "yield:walled-lead", Status: StatusWalled},
	)
	if got := escalationRouteKey("brand-new-lead"); got != "brand-new-lead" {
		t.Fatalf("unknown lead rerouted to %q", got)
	}
	if got := escalationRouteKey("walled-lead"); got != "walled-lead" {
		t.Fatalf("only OPEN twins may absorb credit; got %q", got)
	}
}
