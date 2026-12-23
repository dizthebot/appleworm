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
	if n := DeferStalledNoProgressRows(10, time.Hour, 0); n != 1 {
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

// TestDeferStalledNoProgressRowsAttemptsOnlyArm proves the attempts-only arm: a non-resource-blocked
// lead whose attempts_since_progress reaches the hard cap defers even when it is NOT yet stale by
// calendar time, so a fast churner can no longer re-lease hundreds of times inside one stale window
// (the pre-fix gate required >=minAttempts AND >=staleDays, letting asp reach 362). Resource-blocked
// rows and sub-cap rows are left to their own handlers.
func TestDeferStalledNoProgressRowsAttemptsOnlyArm(t *testing.T) {
	SetDataRoot(t.TempDir())
	prev := currentHostBuildFn
	currentHostBuildFn = func() string { return "26C5056a" }
	t.Cleanup(func() { currentHostBuildFn = prev; hostBuildAt = time.Time{} })
	hostBuildAt = time.Time{}
	now := time.Now().Unix()
	OpenEscalation("fast-churner", "fuzz:exr", "0x41", "")
	OpenEscalation("resource-blocked-churner", "fuzz:exr", "0x41", "")
	OpenEscalation("moderate", "fuzz:exr", "0x41", "")
	withEscalationLock(func() {
		m := readEscalations()
		fc := m["fast-churner"]
		fc.OpenedUnix, fc.LastProgressUnix, fc.Attempts, fc.AttemptsSinceProgress = now, now, 25, 25
		m["fast-churner"] = fc
		rb := m["resource-blocked-churner"]
		rb.OpenedUnix, rb.LastProgressUnix, rb.Attempts, rb.AttemptsSinceProgress = now, now, 25, 25
		rb.ResourceBlockerSubtype = "lab-base-absent"
		m["resource-blocked-churner"] = rb
		md := m["moderate"]
		md.OpenedUnix, md.LastProgressUnix, md.Attempts, md.AttemptsSinceProgress = now, now, 15, 15
		m["moderate"] = md
		writeEscalations(m)
	})
	// stale=30d so the time arm cannot fire for a row that progressed "now"; hard cap=20.
	if n := DeferStalledNoProgressRows(10, 30*24*time.Hour, 20); n != 1 {
		t.Fatalf("attempts-only arm should defer exactly the fast churner, got n=%d", n)
	}
	walled := map[string]bool{}
	for _, e := range ListEscalations("walled") {
		walled[e.LeadKey] = true
	}
	if !walled["fast-churner"] {
		t.Errorf("fast churner (asp=25 >= hard=20) must defer even though not 30d stale")
	}
	if walled["resource-blocked-churner"] {
		t.Errorf("resource-blocked churner must NOT be force-deferred (its own park handler owns it)")
	}
	if walled["moderate"] {
		t.Errorf("moderate row (asp=15 < hard=20, not stale) must stay open")
	}

	// hardAttempts=0 disables the attempts-only arm: a non-stale churner must stay open.
	SetDataRoot(t.TempDir())
	OpenEscalation("fast-churner2", "fuzz:exr", "0x41", "")
	withEscalationLock(func() {
		m := readEscalations()
		fc := m["fast-churner2"]
		fc.OpenedUnix, fc.LastProgressUnix, fc.Attempts, fc.AttemptsSinceProgress = now, now, 25, 25
		m["fast-churner2"] = fc
		writeEscalations(m)
	})
	if n := DeferStalledNoProgressRows(10, 30*24*time.Hour, 0); n != 0 {
		t.Fatalf("hardAttempts=0 must disable the attempts-only arm, got n=%d", n)
	}
}
