package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Regression: the fleet-capacity wait that can FAIL a cycle must come after reapOrphanClones().
//
// Observed on M2 2026-07-31: five consecutive verify-vm cycles errored with
//
//	verify-vm run-slot contention: tart fleet full: running_vms=1 cap=1 running=appleworm-vm-36668
//
// while appleworm-vm-36668 was itself a timed-out run still holding the only fleet slot. The fatal
// 30s wait ran BEFORE reapOrphanClones(), which is what frees exactly that leaked slot, and the
// post-reap check passed timeout 0 so it never waited. Net effect: the check that a leaked slot
// breaks ran before the reap that fixes it, and the wait that mattered did not wait.
func TestFleetCapacityWaitHappensAfterOrphanReap(t *testing.T) {
	b, rerr := os.ReadFile("verifyvm.go")
	if rerr != nil {
		t.Fatalf("read verifyvm.go: %v", rerr)
	}
	src := string(b)

	reapIdx := strings.Index(src, "reapOrphanClones(strings.TrimSpace(lab.Tart.ClonePrefix)")
	if reapIdx < 0 {
		t.Fatal("could not locate the reapOrphanClones call")
	}
	fatalIdx := strings.Index(src, "waitForTartFleetRunCapacity(verifyVMMaxConcurrent(), verifyVMFleetSlotTimeout()")
	if fatalIdx < 0 {
		t.Fatal("could not locate the authoritative fleet-capacity wait")
	}
	if fatalIdx < reapIdx {
		t.Error("the fleet-capacity wait with a real timeout must come AFTER reapOrphanClones(); " +
			"otherwise a slot leaked by a dead run fails the cycle before the reap can free it")
	}

	// The pre-reap probe must be non-fatal: it may record evidence but must not finish(1).
	pre := src[:reapIdx]
	lastPre := strings.LastIndex(pre, "waitForTartFleetRunCapacity(")
	if lastPre >= 0 {
		seg := pre[lastPre:]
		if end := strings.Index(seg, "\n\t// The dominant verify-vm"); end > 0 {
			seg = seg[:end]
		}
		if strings.Contains(seg, "finish(1)") {
			t.Error("the pre-reap fleet probe must not be fatal")
		}
	}
}

// waitForTartFleetRunCapacity itself must actually wait when given a timeout, and must not spin.
func TestFleetCapacityActuallyWaits(t *testing.T) {
	calls := 0
	tart := func(_ int, _ ...string) (string, error) {
		calls++
		if calls < 3 {
			return `[{"Name":"busy-vm","State":"running"}]`, nil
		}
		return `[{"Name":"busy-vm","State":"stopped"}]`, nil
	}
	slept := time.Duration(0)
	cur := time.Unix(1785480000, 0)
	ev, err := waitForTartFleetRunCapacity(1, 30*time.Second,
		tart,
		func(d time.Duration) { slept += d; cur = cur.Add(d) },
		func() time.Time { return cur })
	if err != nil {
		t.Fatalf("should have waited for the slot to free, got %v (%s)", err, ev)
	}
	if slept == 0 {
		t.Error("must sleep between polls rather than busy-spin")
	}

	// timeout 0 must fail immediately without sleeping -- that is why it may only be used for a
	// non-fatal probe.
	slept2 := time.Duration(0)
	_, err2 := waitForTartFleetRunCapacity(1, 0,
		func(_ int, _ ...string) (string, error) { return `[{"Name":"busy","State":"running"}]`, nil },
		func(d time.Duration) { slept2 += d },
		time.Now)
	if err2 == nil {
		t.Error("timeout 0 with a full fleet must return an error")
	}
	if slept2 != 0 {
		t.Error("timeout 0 must not sleep")
	}
}
