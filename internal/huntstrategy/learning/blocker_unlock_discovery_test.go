package learning

import (
	"encoding/json"
	"os"
	"testing"
)

const buMeta = "yield:blocker-unlock:boundary-artifact"

func buDiscovery(t *testing.T, surface, strategy, prim string) AttemptResult {
	t.Helper()
	return AttemptResult{
		Surface: surface, Strategy: strategy, Lead: buMeta, Outcome: "hold",
		Primitive: prim, Boundary: "app sandbox -> victim service", ComponentClass: "xpc-service",
		Evidence: evidenceFile(t, "prim.txt"), Note: "primitive reached on a new victim", Build: "27.3",
	}
}

func TestBlockerUnlockLeadKeyPredicate(t *testing.T) {
	for _, k := range []string{"blocker-unlock:x", "yield:blocker-unlock:x", "YIELD:Blocker-Unlock:x", "blocker-unlock_x", "yield:yield:blocker-unlock_x", BlockerUnlockLead("c:abcd")} {
		if !BlockerUnlockLeadKey(k) {
			t.Errorf("%q must be a blocker-unlock lead", k)
		}
	}
	for _, k := range []string{"", "blocker-unlockx", "capability-opportunity:blocker-unlock:x", "some-lead"} {
		if BlockerUnlockLeadKey(k) {
			t.Errorf("%q must not be a blocker-unlock lead", k)
		}
	}
}

func TestBlockerUnlockDiscoveryOpensOwnRowNotMeta(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation(buMeta, "meta task", evidenceFile(t, "m.txt"), "task")
	bumpAttempt(buMeta)
	r := buDiscovery(t, "StreamingUnzipService", "controlled-load", "controlled-address load FAR=0x4141414148")
	Observe(r)
	key := surfaceStrategyLeadKey(r.Surface, r.Strategy)
	if key != findingLeadKey(Finding{Surface: r.Surface, Strategy: r.Strategy}) {
		t.Fatalf("discovered key must equal the finding lead key, got %q", key)
	}
	e := openedStage(t, key)
	if e.Stage != StagePrimitive || e.Status != StatusOpen || e.Primitive != r.Primitive || e.Build != "27.3" {
		t.Fatalf("discovered row wrong: %+v", e)
	}
	meta := openedStage(t, buMeta)
	if meta.AttemptsSinceProgress != 1 || meta.Primitive != "" || meta.Attempts != 1 {
		t.Fatalf("meta row must be untouched by a discovery: %+v", meta)
	}
	evs := OutcomeEventsForLead(buMeta)
	if len(evs) != 1 || evs[0].Primitive != r.Primitive {
		t.Fatalf("outcome row must keep the meta lead: %+v", evs)
	}
}

func TestBlockerUnlockTwoVictimsTwoRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(buDiscovery(t, "StreamingUnzipService", "load", "ctrl load"))
	Observe(buDiscovery(t, "nearbyd", "nsxpc-typeconf", "typeconf crash"))
	rows := readEscalations()
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %d: %+v", len(rows), rows)
	}
	if _, ok := rows[buMeta]; ok {
		t.Fatalf("no meta row must be created by discoveries")
	}
}

func TestBlockerUnlockSameVictimTwiceBumpsOneRow(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := buDiscovery(t, "nearbyd", "nsxpc-typeconf", "typeconf crash")
	Observe(r)
	Observe(r)
	rows := readEscalations()
	if len(rows) != 1 {
		t.Fatalf("want 1 row, got %+v", rows)
	}
	e := rows[surfaceStrategyLeadKey(r.Surface, r.Strategy)]
	if e.AttemptsSinceProgress != 1 || e.Attempts != 1 {
		t.Fatalf("second observation must bump asp+1 on the same row: %+v", e)
	}
}

func TestBlockerUnlockWithoutTypedPrimitiveRoutesAsBefore(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation(buMeta, "meta task", evidenceFile(t, "m.txt"), "task")
	Observe(AttemptResult{Surface: "nearbyd", Strategy: "probe", Lead: buMeta, Outcome: "rejected", Note: "no luck"})
	rows := readEscalations()
	if len(rows) != 1 || rows[buMeta].AttemptsSinceProgress != 1 {
		t.Fatalf("untyped blocker-unlock must bump the meta row only: %+v", rows)
	}
}

func TestBlockerUnlockDiscoveryWithoutProgressStillBumpsMeta(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation(buMeta, "meta task", evidenceFile(t, "m.txt"), "task")
	r := buDiscovery(t, "nearbyd", "probe", "claimed primitive")
	r.Evidence = "" // evidence-free primitive claim opens nothing
	Observe(r)
	rows := readEscalations()
	if len(rows) != 1 || rows[buMeta].AttemptsSinceProgress != 1 {
		t.Fatalf("a discovery-shaped attempt that opened no row keeps charging the meta task: %+v", rows)
	}
}

func TestNonBlockerUnlockLeadRoutesAsBefore(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := buDiscovery(t, "nearbyd", "nsxpc-typeconf", "typeconf crash")
	r.Lead = "some-ordinary-lead"
	Observe(r)
	rows := readEscalations()
	if len(rows) != 1 || rows["some-ordinary-lead"].Stage != StagePrimitive {
		t.Fatalf("ordinary lead must key by its own lead: %+v", rows)
	}
}

func TestBlockerUnlockWallLeadStaysOnMeta(t *testing.T) {
	r := buDiscovery(t, "nearbyd", "x", "p")
	r.WallLead = true
	if k := blockerUnlockDiscoveryKey(r); k != "" {
		t.Fatalf("a wall assertion terminates the meta task, never a discovery: %q", k)
	}
}

func TestBlockerUnlockImplicitConversionAdvancesDiscoveredRow(t *testing.T) {
	SetDataRoot(t.TempDir())
	disc := buDiscovery(t, "StreamingUnzipService", "load", "ctrl load")
	key := surfaceStrategyLeadKey(disc.Surface, disc.Strategy)
	Observe(disc)
	for i := 0; i < 3; i++ {
		bumpAttempt(key)
	}
	OpenPrimitiveEscalation(buMeta, "meta task", evidenceFile(t, "m.txt"), "task")
	leak := AttemptResult{
		Surface: disc.Surface, Strategy: disc.Strategy, Lead: buMeta, Outcome: "leaked",
		Primitive: disc.Primitive, Boundary: disc.Boundary,
		Evidence: evidenceFile(t, "victim_leak.txt"), Note: "victim returned another document's bytes",
	}
	Observe(leak)
	if e := openedStage(t, key); e.Stage != StageArtifact || e.AttemptsSinceProgress != 0 {
		t.Fatalf("implicit conversion must advance the DISCOVERED row, got %+v", e)
	}
	if m := openedStage(t, buMeta); m.Stage != StagePrimitive {
		t.Fatalf("meta row must not convert: %+v", m)
	}
}

func buOutcome(t *testing.T, ev OutcomeEvent) {
	t.Helper()
	b, _ := json.Marshal(ev)
	f, err := os.OpenFile(outcomeFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
	invalidateOutcomeReadAllCache()
}

func TestBackfillBlockerUnlockDiscoveries(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := func(unix int64, surface, strategy, prim, bound, note string) OutcomeEvent {
		return OutcomeEvent{Unix: unix, Surface: surface, Strategy: strategy, Outcome: "hold", Lead: buMeta,
			Primitive: prim, Boundary: bound, Evidence: "/nonexistent/ev.txt", Note: note, Build: "27.3"}
	}
	buOutcome(t, ev(1, "StreamingUnzipService", "load", "old prim", "b", "n1"))
	buOutcome(t, ev(2, "StreamingUnzipService", "load", "new prim", "b", "n2"))
	buOutcome(t, ev(3, "nearbyd", "typeconf", "", "uid 501 -> 268", "boundary only"))
	buOutcome(t, ev(4, "walledthing", "x", "p", "b", "n"))
	buOutcome(t, ev(5, "existingthing", "x", "p", "b", "n"))
	buOutcome(t, ev(6, "deadend", "x", "p", "b", "self-boundary only"))
	buOutcome(t, OutcomeEvent{Unix: 7, Surface: "ordinary", Strategy: "x", Outcome: "hold", Lead: "plain-lead", Primitive: "p", Evidence: "/e", Note: "n"})
	buOutcome(t, OutcomeEvent{Unix: 8, Surface: "notyped", Strategy: "x", Outcome: "hold", Lead: buMeta, Evidence: "/e", Note: "n"})
	withEscalationLock(func() {
		m := readEscalations()
		m["walledthing-x"] = Escalation{LeadKey: "walledthing-x", Status: StatusWalled, Stage: StagePrimitive}
		m["yield:existingthing-x"] = Escalation{LeadKey: "yield:existingthing-x", Status: StatusOpen, Stage: StageArtifact}
		writeEscalations(m)
	})
	if n := BackfillBlockerUnlockDiscoveries(); n != 2 {
		t.Fatalf("want 2 rows opened, got %d: %+v", n, readEscalations())
	}
	rows := readEscalations()
	su := rows["streamingunzipservice-load"]
	if su.Stage != StagePrimitive || su.Primitive != "new prim" || su.NextMutation != "n2" {
		t.Fatalf("must open from the newest outcome: %+v", su)
	}
	nb := rows["nearbyd-typeconf"]
	if nb.Stage != StageBoundary || nb.Boundary != "uid 501 -> 268" {
		t.Fatalf("boundary-only discovery must open at boundary: %+v", nb)
	}
	if rows["walledthing-x"].Status != StatusWalled {
		t.Fatalf("walled row must stay walled")
	}
	for _, k := range []string{"deadend-x", "ordinary-x", "notyped-x"} {
		if _, ok := rows[k]; ok {
			t.Fatalf("%s must not be opened", k)
		}
	}
	if n := BackfillBlockerUnlockDiscoveries(); n != 0 {
		t.Fatalf("second run must be a no-op, got %d", n)
	}
	if len(readEscalations()) != len(rows) {
		t.Fatalf("second run changed the ledger")
	}
}
