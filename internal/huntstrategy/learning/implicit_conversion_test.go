package learning

import "testing"

// An agent that captures the decisive Gate-0 artifact on a lead sitting at a sub-artifact rung
// (primitive / boundary) often omits -converted. The artifact is the conversion; routing must not
// count it as a no-progress attempt.

func openedStage(t *testing.T, key string) Escalation {
	t.Helper()
	rows := readEscalations()
	e, ok := rows[key]
	if !ok {
		t.Fatalf("no escalation row for %q: %+v", key, rows)
	}
	return e
}

func seedPrimitive(t *testing.T, key string) {
	t.Helper()
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation(key, "parser surface", evidenceFile(t, "seed.txt"), "primitive reached")
	for i := 0; i < 5; i++ {
		bumpAttempt(key)
	}
	if e := openedStage(t, key); e.Stage != StagePrimitive || e.AttemptsSinceProgress != 5 {
		t.Fatalf("seed setup wrong: %+v", e)
	}
}

func leakedNoFlags(t *testing.T, key string) AttemptResult {
	t.Helper()
	return AttemptResult{
		Surface: "parser surface", Strategy: "decisive-run", Lead: key, Outcome: "leaked",
		Evidence: evidenceFile(t, "victim_leak.txt"), Note: "victim returned another document's bytes",
	}
}

func TestImplicitConversionAdvancesPrimitiveEscalation(t *testing.T) {
	const key = "implicit-prim"
	seedPrimitive(t, key)
	rw := Observe(leakedNoFlags(t, key))
	e := openedStage(t, key)
	if e.Stage != StageArtifact || e.AttemptsSinceProgress != 0 {
		t.Fatalf("decisive artifact on a primitive lead must advance and reset asp, got stage=%s asp=%d", e.Stage, e.AttemptsSinceProgress)
	}
	if rw < RewardConverted {
		t.Fatalf("implicit conversion pays the conversion reward, got %v", rw)
	}
	evs := OutcomeEventsForLead(key)
	if len(evs) == 0 || !evs[len(evs)-1].ImplicitConversion || !evs[len(evs)-1].Converted {
		t.Fatalf("outcome row must carry typed implicit_conversion + converted: %+v", evs)
	}
}

func TestImplicitConversionBoundaryLandsAtArtifact(t *testing.T) {
	const key = "implicit-boundary"
	SetDataRoot(t.TempDir())
	OpenBoundaryEscalation(key, "daemon surface", evidenceFile(t, "b.txt"), "uid-501 -> root", "boundary proven")
	bumpAttempt(key)
	if e := openedStage(t, key); e.Stage != StageBoundary {
		t.Fatalf("setup: %+v", e)
	}
	Observe(leakedNoFlags(t, key))
	e := openedStage(t, key)
	if e.Stage != StageArtifact || e.AttemptsSinceProgress != 0 {
		t.Fatalf("artifact-backed boundary conversion must land at artifact (never rce), got stage=%s asp=%d", e.Stage, e.AttemptsSinceProgress)
	}
}

func TestNextStageBoundaryIsPrimitive(t *testing.T) {
	got := nextStage(StageBoundary)
	if got == StageRCE {
		t.Fatalf("nextStage(boundary) must never jump to rce")
	}
	if got != StagePrimitive {
		t.Fatalf("nextStage(boundary) = %s, want primitive", got)
	}
}

func TestPlainAdvanceFromBoundaryIsNeverRCE(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenBoundaryEscalation("adv-boundary", "daemon surface", evidenceFile(t, "b.txt"), "uid-501 -> root", "boundary proven")
	AdvanceEscalation("adv-boundary", "")
	if e := openedStage(t, "adv-boundary"); e.Stage != StagePrimitive {
		t.Fatalf("plain advance from boundary must be primitive, got %s", e.Stage)
	}
}

func TestExplicitConvertedBoundaryWithArtifactLandsAtArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	const key = "explicit-boundary"
	OpenBoundaryEscalation(key, "daemon surface", evidenceFile(t, "b.txt"), "uid-501 -> root", "boundary proven")
	r := leakedNoFlags(t, key)
	r.Converted = true
	Observe(r)
	if e := openedStage(t, key); e.Stage != StageArtifact {
		t.Fatalf("got %s", e.Stage)
	}
}

func TestImplicitConversionSecondClaimDoesNotRebankOrReadvance(t *testing.T) {
	const key = "implicit-twice"
	seedPrimitive(t, key)
	Observe(leakedNoFlags(t, key))
	first := openedStage(t, key)
	rw := Observe(leakedNoFlags(t, key))
	second := openedStage(t, key)
	if second.Stage != first.Stage {
		t.Fatalf("second identical claim re-advanced: %s -> %s", first.Stage, second.Stage)
	}
	if rw >= RewardConverted {
		t.Fatalf("second identical claim re-banked the conversion reward: %v", rw)
	}
	evs := OutcomeEventsForLead(key)
	if evs[len(evs)-1].ImplicitConversion {
		t.Fatalf("second claim must not be marked implicit (stage already artifact)")
	}
}

func TestImplicitConversionNoEscalationRowIsLegacy(t *testing.T) {
	SetDataRoot(t.TempDir())
	const key = "implicit-none"
	rw := Observe(leakedNoFlags(t, key))
	if rw >= RewardConverted {
		t.Fatalf("no escalation row: must not pay conversion, got %v", rw)
	}
	if n := len(readEscalations()); n != 0 {
		t.Fatalf("no escalation row: must not open one, got %d", n)
	}
	for _, ev := range OutcomeEventsForLead(key) {
		if ev.ImplicitConversion || ev.Converted {
			t.Fatalf("no implicit claim expected: %+v", ev)
		}
	}
}

func TestImplicitConversionAlreadyArtifactStageBumps(t *testing.T) {
	const key = "implicit-artifact-stage"
	seedPrimitive(t, key)
	AdvanceEscalation(key, "")
	if e := openedStage(t, key); e.Stage != StageArtifact {
		t.Fatalf("setup: %+v", e)
	}
	bumpAttempt(key)
	Observe(leakedNoFlags(t, key))
	e := openedStage(t, key)
	if e.Stage != StageArtifact || e.AttemptsSinceProgress != 2 {
		t.Fatalf("artifact-stage lead must bump (asp 1->2), got stage=%s asp=%d", e.Stage, e.AttemptsSinceProgress)
	}
}

func TestImplicitConversionFailedArtifactBumps(t *testing.T) {
	const key = "implicit-noartifact"
	seedPrimitive(t, key)
	r := leakedNoFlags(t, key)
	r.Evidence = "" // no captured bytes: fails HasArtifact
	Observe(r)
	e := openedStage(t, key)
	if e.Stage != StagePrimitive || e.AttemptsSinceProgress != 6 {
		t.Fatalf("artifact-less leak must bump, got stage=%s asp=%d", e.Stage, e.AttemptsSinceProgress)
	}
}

func TestImplicitConversionKilledFPDowngradesToBump(t *testing.T) {
	const key = "implicit-killed"
	seedPrimitive(t, key)
	r := leakedNoFlags(t, key)
	r.Build = "26A0000a"
	if err := RecordFalsePositiveClassified(r, "sig", "disproved", "oracle-tautology", 5); err != nil {
		t.Fatal(err)
	}
	rw := Observe(r)
	e := openedStage(t, key)
	if e.Stage != StagePrimitive || e.AttemptsSinceProgress != 6 {
		t.Fatalf("killed-fp arm must downgrade and bump, got stage=%s asp=%d", e.Stage, e.AttemptsSinceProgress)
	}
	if rw >= RewardConverted {
		t.Fatalf("killed-fp implicit claim banked %v", rw)
	}
}

func TestImplicitConversionSandboxImpactGateRoutesAsToday(t *testing.T) {
	const key = "implicit-sandbox"
	seedPrimitive(t, key)
	r := leakedNoFlags(t, key)
	r.AttackerSandboxed = true // no typed -sandbox-impact: impact gate downgrades
	Observe(r)
	e := openedStage(t, key)
	if e.Stage != StagePrimitive || e.AttemptsSinceProgress != 6 {
		t.Fatalf("impact-gated claim must route as an unflagged leak (bump), got stage=%s asp=%d", e.Stage, e.AttemptsSinceProgress)
	}
	evs := OutcomeEventsForLead(key)
	if got := evs[len(evs)-1].Outcome; got != "leaked" {
		t.Fatalf("downgraded implicit claim must keep its recorded outcome, got %q", got)
	}
}

func TestImplicitConversionPreTargetBlockedUnchanged(t *testing.T) {
	const key = "implicit-pretarget"
	seedPrimitive(t, key)
	r := leakedNoFlags(t, key)
	r.PreTargetBlocked, r.PreTargetBlockedSet = true, true
	Observe(r)
	if e := openedStage(t, key); e.Stage != StagePrimitive {
		t.Fatalf("pre-target-blocked attempt must not convert, got %s", e.Stage)
	}
	for _, ev := range OutcomeEventsForLead(key) {
		if ev.ImplicitConversion {
			t.Fatalf("pre-target-blocked row marked implicit: %+v", ev)
		}
	}
}

func TestImplicitConversionSelfHarnessAndSameUIDDoNotAdvance(t *testing.T) {
	for name, mut := range map[string]func(*AttemptResult){
		"self-harness": func(r *AttemptResult) { r.SelfHarness = true },
		"same-uid":     func(r *AttemptResult) { r.BoundaryUIDsReported, r.AttackerUID, r.VictimUID = true, 501, 501 },
	} {
		key := "implicit-" + name
		seedPrimitive(t, key)
		r := leakedNoFlags(t, key)
		mut(&r)
		Observe(r)
		if e := openedStage(t, key); e.Stage != StagePrimitive {
			t.Fatalf("%s: must not advance, got %s", name, e.Stage)
		}
	}
}

func TestImplicitConversionExplicitNovelUntouched(t *testing.T) {
	const key = "implicit-novel"
	seedPrimitive(t, key)
	r := leakedNoFlags(t, key)
	r.Novel = true
	Observe(r)
	for _, ev := range OutcomeEventsForLead(key) {
		if ev.ImplicitConversion {
			t.Fatalf("an explicit -novel claim is not an implicit conversion: %+v", ev)
		}
	}
}
