package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A crash that was downgraded under an OLD gate must be re-evaluated against the CURRENT gates; a row
// that passes now and has no escalation row is routed through the live path (finding + escalation).
// The reverse direction (banked, but failing now) is surfaced, never closed.

func regateIgnoredCrash(t *testing.T, lead, surface, evidence string) {
	t.Helper()
	recordIgnoredSubmission(AttemptResult{
		Surface: surface, Strategy: "out-of-process", Outcome: "crashed", Lead: lead,
		Evidence: evidence, FAR: "0x10d400000", Note: "OOP crash",
	}, "invalid Gate-0: crash artifact is self-harness, DoS-class, or otherwise not a bankable controlled crash")
}

func useRegateRoot(t *testing.T) {
	t.Helper()
	old := DataRoot()
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(old) })
	oldRev := regateRevision
	regateRevision = func() string { return "" }
	t.Cleanup(func() { regateRevision = oldRev })
}

func TestRegateRoutesDowngradedCrashThatPassesCurrentGates(t *testing.T) {
	useRegateRoot(t)
	ev := writeFixtureIPS(t, "victim.ips", privilegedOOBReadIPSFixture)
	regateIgnoredCrash(t, "crashwatch:victimd", "crashwatch:victimd", ev)

	rep := RegateCrashArtifacts(RegateOptions{})
	if rep.Routed != 1 {
		t.Fatalf("want 1 routed, got %+v", rep)
	}
	e, ok := readEscalations()[escalationRouteKey(leadKey(AttemptResult{Lead: "crashwatch:victimd", Surface: "crashwatch:victimd"}))]
	if !ok || e.Status != StatusOpen || e.Stage != StageArtifact {
		t.Fatalf("live routing must open an artifact-stage row, got %+v ok=%v", e, ok)
	}
	if len(ConfirmedFindings()) != 1 {
		t.Fatalf("finding must be banked so reconcile does not wall the row, got %d", len(ConfirmedFindings()))
	}
	again := RegateCrashArtifacts(RegateOptions{})
	if again.Routed != 0 || len(ConfirmedFindings()) != 1 {
		t.Fatalf("second run must be a no-op, got %+v", again)
	}
}

func TestRegateDryRunWritesNothing(t *testing.T) {
	useRegateRoot(t)
	ev := writeFixtureIPS(t, "victim.ips", privilegedOOBReadIPSFixture)
	regateIgnoredCrash(t, "crashwatch:victimd", "crashwatch:victimd", ev)
	rep := RegateCrashArtifacts(RegateOptions{DryRun: true})
	if rep.Routed != 1 || len(rep.Rows) == 0 || rep.Rows[0].Action != RegateRoute {
		t.Fatalf("dry run must report the would-route row, got %+v", rep)
	}
	if len(readEscalations()) != 0 || len(ConfirmedFindings()) != 0 {
		t.Fatal("dry run must not write escalations or findings")
	}
}

func TestRegateLeavesStillFailingRowsAlone(t *testing.T) {
	useRegateRoot(t)
	ev := writeFixtureIPS(t, "nulldef.ips", privilegedNullDerefIPSFixture)
	regateIgnoredCrash(t, "crashwatch:nulld", "crashwatch:nulld", ev)
	rep := RegateCrashArtifacts(RegateOptions{})
	if rep.Routed != 0 || len(readEscalations()) != 0 {
		t.Fatalf("a DoS-class crash must stay downgraded, got %+v", rep)
	}
}

func TestRegateNeverReopensRootCausedWall(t *testing.T) {
	useRegateRoot(t)
	ev := writeFixtureIPS(t, "victim.ips", privilegedOOBReadIPSFixture)
	regateIgnoredCrash(t, "crashwatch:victimd", "crashwatch:victimd", ev)
	key := escalationRouteKey(leadKey(AttemptResult{Lead: "crashwatch:victimd", Surface: "crashwatch:victimd"}))
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{key: {LeadKey: key, Surface: "crashwatch:victimd", Stage: StageArtifact, Status: StatusWalled, WallReason: "hard_wall: root caused"}})
	})
	rep := RegateCrashArtifacts(RegateOptions{})
	if rep.Routed != 0 {
		t.Fatalf("walled row must not be reopened, got %+v", rep)
	}
	if got := readEscalations()[key]; got.Status != StatusWalled {
		t.Fatalf("wall changed: %+v", got)
	}
}

func TestRegateSurfacesBankedCrashFailingCurrentGates(t *testing.T) {
	useRegateRoot(t)
	ev := writeFixtureIPS(t, "nulldef.ips", privilegedNullDerefIPSFixture)
	recordFinding(AttemptResult{Surface: "crashwatch:oldbank", Strategy: "s", Outcome: "crashed", Lead: "crashwatch:oldbank", Novel: true, FAR: "0x10d400000", Evidence: ev}, 5)
	rep := RegateCrashArtifacts(RegateOptions{})
	if rep.Surfaced != 1 {
		t.Fatalf("want 1 surfaced, got %+v", rep)
	}
	if got := ConfirmedFindings(); len(got) != 1 {
		t.Fatal("surfacing must never close or delete the banked finding")
	}
	if s := RegateSurfaced(); len(s) != 1 || s[0].Lead != "crashwatch:oldbank" || s[0].Verdict == "" {
		t.Fatalf("surfaced rows must persist for the doctor check, got %+v", s)
	}
	if again := RegateCrashArtifacts(RegateOptions{}); again.Surfaced != 1 || len(RegateSurfaced()) != 1 {
		t.Fatalf("surfacing must be stable across runs, got %+v", again)
	}
}

func TestRegateCacheKeyedOnBinaryRevision(t *testing.T) {
	useRegateRoot(t)
	ev := writeFixtureIPS(t, "victim.ips", privilegedOOBReadIPSFixture)
	regateIgnoredCrash(t, "crashwatch:victimd", "crashwatch:victimd", ev)
	RegateCrashArtifacts(RegateOptions{DryRun: true})
	if _, err := os.Stat(regateCacheFile()); err == nil {
		t.Fatal("no vcs revision (or dry run) must not persist a cache")
	}
	regateRevision = func() string { return "rev1" }
	RegateCrashArtifacts(RegateOptions{})
	withEscalationLock(func() { writeEscalations(map[string]Escalation{}) })
	var c regateCache
	b, err := os.ReadFile(regateCacheFile())
	if err != nil || json.Unmarshal(b, &c) != nil || c.Revision != "rev1" || len(c.Entries) == 0 {
		t.Fatalf("cache must be keyed on revision, got %+v err=%v", c, err)
	}
	// a poisoned entry is honoured while the revision is unchanged, and discarded when it changes
	for k, v := range c.Entries {
		v.Pass = false
		c.Entries[k] = v
	}
	b, _ = json.Marshal(c)
	_ = os.WriteFile(regateCacheFile(), b, 0o644)
	if rep := RegateCrashArtifacts(RegateOptions{DryRun: true}); rep.Routed != 0 || !rep.CacheHit {
		t.Fatalf("same revision must reuse the cached decision, got %+v", rep)
	}
	regateRevision = func() string { return "rev2" }
	if rep := RegateCrashArtifacts(RegateOptions{DryRun: true}); rep.Routed != 1 || rep.CacheHit {
		t.Fatalf("a new revision must recompute, got %+v", rep)
	}
	_ = filepath.Join
}
