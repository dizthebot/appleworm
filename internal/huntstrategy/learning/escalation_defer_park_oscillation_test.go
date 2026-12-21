package learning

import (
	"testing"
	"time"
)

// A DeferStaleBacklogRows / DeferStalledNoProgressRows wall must survive ReconcileEscalationAliases
// until a typed delta (host-build change, own-lead resource_delta, progress after the park). The
// pre-fix normalizer reopened every such row unconditionally, forced asp to 9 and refreshed
// LastAttemptUnix, so the next backlog pass re-walled it: a wall<->reopen oscillation.
func TestDeferParkSurvivesAliasReconcileUntilTypedDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	build := "26C5056a"
	prev := currentHostBuildFn
	currentHostBuildFn = func() string { return build }
	t.Cleanup(func() { currentHostBuildFn = prev; hostBuildAt = time.Time{} })
	hostBuildAt = time.Time{}

	OpenEscalation("stale-zero", "fuzz:exr", "0x41", "")
	OpenEscalation("stalled-attempted", "fuzz:exr", "0x41", "")
	old := time.Now().Add(-100 * 24 * time.Hour).Unix()
	withEscalationLock(func() {
		m := readEscalations()
		z := m["stale-zero"]
		z.OpenedUnix, z.Attempts = old, 0
		m["stale-zero"] = z
		s := m["stalled-attempted"]
		s.OpenedUnix, s.LastProgressUnix, s.Attempts, s.AttemptsSinceProgress = old, old, 12, 12
		m["stalled-attempted"] = s
		writeEscalations(m)
	})
	if n := DeferStaleBacklogRows(time.Hour); n != 1 {
		t.Fatalf("backlog defer n=%d", n)
	}
	if n := DeferStalledNoProgressRows(10, time.Hour); n != 1 {
		t.Fatalf("stalled defer n=%d", n)
	}
	snap := func() map[string]Escalation {
		var m map[string]Escalation
		withEscalationLock(func() { m = readEscalations() })
		return m
	}
	before := snap()
	for _, k := range []string{"stale-zero", "stalled-attempted"} {
		if before[k].Status != StatusWalled || before[k].ParkOrigin == "" || before[k].ParkHostBuild != build {
			t.Fatalf("%s not stamped: %+v", k, before[k])
		}
	}

	for i := 0; i < 2; i++ {
		ReconcileEscalationAliases()
		after := snap()
		for _, k := range []string{"stale-zero", "stalled-attempted"} {
			a, b := after[k], before[k]
			if a.Status != StatusWalled || a.AttemptsSinceProgress != b.AttemptsSinceProgress || a.LastAttemptUnix != b.LastAttemptUnix {
				t.Fatalf("pass %d: %s oscillated: before=%+v after=%+v", i, k, b, a)
			}
		}
	}

	// Typed delta 1: host build bump reopens both, without forcing counters or the attempt clock.
	build = "26C62"
	hostBuildAt = time.Time{}
	ReconcileEscalationAliases()
	after := snap()
	for _, k := range []string{"stale-zero", "stalled-attempted"} {
		a, b := after[k], before[k]
		if a.Status != StatusOpen {
			t.Fatalf("%s must reopen on a host-build change: %+v", k, a)
		}
		if a.AttemptsSinceProgress != b.AttemptsSinceProgress || a.LastAttemptUnix != b.LastAttemptUnix {
			t.Errorf("%s: typed reopen reset counters/clock: before=%+v after=%+v", k, b, a)
		}
		if a.ParkOrigin != "" || a.WallReason != "" {
			t.Errorf("%s: park stamp not cleared: %+v", k, a)
		}
	}
}

func TestDeferParkReleasedByOwnLeadResourceDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	prev := currentHostBuildFn
	currentHostBuildFn = func() string { return "26C5056a" }
	t.Cleanup(func() { currentHostBuildFn = prev; hostBuildAt = time.Time{} })
	hostBuildAt = time.Time{}
	OpenEscalation("delta-lead", "fuzz:exr", "0x41", "")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["delta-lead"]
		e.OpenedUnix = time.Now().Add(-100 * 24 * time.Hour).Unix()
		m["delta-lead"] = e
		writeEscalations(m)
	})
	DeferStaleBacklogRows(time.Hour)
	ReconcileEscalationAliases()
	if got := ListEscalations("walled"); len(got) != 1 {
		t.Fatalf("park must hold without a delta: %+v", got)
	}
	ApplyFeedbackEscalationResourceState(FeedbackRecord{Kind: "observation", Lead: "delta-lead", ResourceDelta: true, FailureSubtype: labBaseAbsentSubtype, Unix: time.Now().Unix() + 5})
	ReconcileEscalationAliases()
	if got := ListEscalations("open"); len(got) != 1 {
		t.Fatalf("own-lead resource_delta must reopen the defer park: open=%+v", got)
	}
}
