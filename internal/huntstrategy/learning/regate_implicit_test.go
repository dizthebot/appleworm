package learning

import (
	"encoding/json"
	"testing"
	"time"
)

// Rows observed before Observe claimed implicit conversions were recorded plain and counted as
// no-progress against an escalation they decided. The regate pass replays them through applyClaimGates.

func useImplicitRegateRoot(t *testing.T) {
	t.Helper()
	useRegateRoot(t)
}

func plainLeak(t *testing.T, key string) AttemptResult {
	t.Helper()
	return AttemptResult{
		Surface: "parser surface", Strategy: "decisive-run", Lead: key, Outcome: "leaked",
		Evidence: evidenceFile(t, "victim_leak.txt"), Note: "victim returned another document's bytes",
	}
}

func seedOpenPrimitive(t *testing.T, key string) {
	t.Helper()
	OpenPrimitiveEscalation(key, "parser surface", evidenceFile(t, "seed.txt"), "primitive reached")
	for i := 0; i < 5; i++ {
		bumpAttempt(key)
	}
}

func findingsOfKind(kind string) int {
	n := 0
	for _, f := range ConfirmedFindings() {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

func implicitRows(rep RegateReport) int {
	n := 0
	for _, r := range rep.Rows {
		if r.Action == RegateRouteImplicitConversion {
			n++
		}
	}
	return n
}

func TestRegateImplicitReplayBanksAndAdvancesOnce(t *testing.T) {
	useImplicitRegateRoot(t)
	const key = "stranded-prim"
	seedOpenPrimitive(t, key)
	RecordOutcome(plainLeak(t, key)) // plain row: no finding, no advance
	before := len(readAllCached())

	rep := RegateCrashArtifacts(RegateOptions{})
	if implicitRows(rep) != 1 || rep.Routed != 1 {
		t.Fatalf("want 1 implicit route, got %+v", rep)
	}
	if e := openedStage(t, key); e.Stage != StageArtifact || e.AttemptsSinceProgress != 0 {
		t.Fatalf("escalation must advance to artifact, got %+v", e)
	}
	if findingsOfKind("leak") != 1 {
		t.Fatalf("want one banked leak, got %d", findingsOfKind("leak"))
	}
	if after := len(readAllCached()); after != before {
		t.Fatalf("replay must not append outcome rows: %d -> %d", before, after)
	}
	again := RegateCrashArtifacts(RegateOptions{})
	if implicitRows(again) != 0 || again.Routed != 0 || findingsOfKind("leak") != 1 {
		t.Fatalf("second run must be a no-op, got %+v", again)
	}
}

func TestRegateImplicitReplayNoOpWhenEscalationNotSubArtifactOpen(t *testing.T) {
	useImplicitRegateRoot(t)
	const key = "already-artifact"
	OpenEscalation(key, "parser surface", "", evidenceFile(t, "a.txt"))
	RecordOutcome(plainLeak(t, key))
	if rep := RegateCrashArtifacts(RegateOptions{}); implicitRows(rep) != 0 || findingsOfKind("leak") != 0 {
		t.Fatalf("artifact-stage escalation must not replay: %+v", rep)
	}

	const walled = "walled-prim"
	seedOpenPrimitive(t, walled)
	withEscalationLock(func() {
		m := readEscalations()
		e := m[walled]
		e.Status = StatusWalled
		m[walled] = e
		writeEscalations(m)
	})
	RecordOutcome(plainLeak(t, walled))
	if rep := RegateCrashArtifacts(RegateOptions{}); implicitRows(rep) != 0 || findingsOfKind("leak") != 0 {
		t.Fatalf("walled escalation must not replay: %+v", rep)
	}
}

func TestRegateImplicitReplaySameUIDWithoutSandboxIsNoOp(t *testing.T) {
	useImplicitRegateRoot(t)
	const key = "same-uid"
	seedOpenPrimitive(t, key)
	r := plainLeak(t, key)
	r.BoundaryUIDsReported, r.AttackerUID, r.VictimUID = true, 501, 501
	RecordOutcome(r)
	rep := RegateCrashArtifacts(RegateOptions{})
	if implicitRows(rep) != 0 || findingsOfKind("leak") != 0 {
		t.Fatalf("same-uid victim with no sandboxed attacker must not convert: %+v", rep)
	}
	if e := openedStage(t, key); e.Stage != StagePrimitive {
		t.Fatalf("escalation must stay at primitive, got %+v", e)
	}
}

func TestRegateImplicitReplayDryRunWritesNothing(t *testing.T) {
	useImplicitRegateRoot(t)
	const key = "dry-prim"
	seedOpenPrimitive(t, key)
	RecordOutcome(plainLeak(t, key))
	rep := RegateCrashArtifacts(RegateOptions{DryRun: true})
	if implicitRows(rep) != 1 {
		t.Fatalf("dry run must report the would-route row, got %+v", rep)
	}
	if e := openedStage(t, key); e.Stage != StagePrimitive || e.AttemptsSinceProgress != 5 {
		t.Fatalf("dry run must not touch the escalation: %+v", e)
	}
	if findingsOfKind("leak") != 0 {
		t.Fatal("dry run must not bank a finding")
	}
}

func TestRegateImplicitReplayOneRoutePerKeyAndWindow(t *testing.T) {
	useImplicitRegateRoot(t)
	const key = "two-rows"
	seedOpenPrimitive(t, key)
	RecordOutcome(plainLeak(t, key))
	second := plainLeak(t, key)
	second.Strategy = "decisive-run-2"
	RecordOutcome(second)
	rep := RegateCrashArtifacts(RegateOptions{})
	if implicitRows(rep) != 1 {
		t.Fatalf("at most one replay per escalation key per run, got %+v", rep)
	}

	// An out-of-window row is not scanned.
	const old = "old-row"
	seedOpenPrimitive(t, old)
	ev := OutcomeEvent{Unix: time.Now().Add(-90 * 24 * time.Hour).Unix(), Surface: "parser surface", Strategy: "s", Outcome: "leaked", Lead: old, Evidence: evidenceFile(t, "old.txt")}
	line, _ := json.Marshal(ev)
	outMu.Lock()
	_ = appendLineLocked(outcomeFile(), append(line, '\n'))
	outMu.Unlock()
	invalidateOutcomeReadAllCache()
	if rep := RegateCrashArtifacts(RegateOptions{}); implicitRows(rep) != 0 {
		t.Fatalf("90-day-old row is outside the default window: %+v", rep)
	}
	if rep := RegateCrashArtifacts(RegateOptions{ImplicitWindowDays: 120}); implicitRows(rep) != 1 {
		t.Fatalf("widened window must reach the old row: %+v", rep)
	}
}
