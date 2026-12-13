package learning

import "testing"

// OpenBoundaryEscalation documents that "a later reached-primitive promotes the same lead to
// StagePrimitive via OpenPrimitiveEscalation", but OpenPrimitiveEscalation treated every existing open
// row as a repeat hold: it bumped the no-progress counter and kept the stage. Live 2026-12-13: the
// Quarantine.kext setinfo_common lead (uid-501 writes a qtn xattr root cannot remove onto the
// SIP-protected XProtect binary; exec denied on a SIP-on VM) recorded its typed primitive + evidence
// and stayed at boundary with asp 5, drifting toward the stalled-row defer instead of the finishing lane.
func TestReachedPrimitivePromotesOpenBoundaryRow(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenBoundaryEscalation("lead-q", "Quarantine.kext", "/tmp/b.txt", "uid-501 -> kernel", "boundary proven")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["lead-q"]
		e.AttemptsSinceProgress = 5
		m["lead-q"] = e
		writeEscalations(m)
	})
	OpenPrimitiveEscalation("lead-q", "Quarantine.kext", "/tmp/p.txt", "setinfo_common skips the sandbox vnode check")
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StagePrimitive {
		t.Fatalf("a reached primitive must promote the open boundary row to primitive: %+v", open)
	}
	if open[0].AttemptsSinceProgress != 0 {
		t.Fatalf("boundary -> primitive is a rung climb (progress); asp=%d", open[0].AttemptsSinceProgress)
	}
	if open[0].Evidence != "/tmp/p.txt" {
		t.Fatalf("the primitive's evidence must replace the boundary evidence, got %q", open[0].Evidence)
	}
	// A repeat hold on the now-primitive row is still a no-progress attempt.
	OpenPrimitiveEscalation("lead-q", "Quarantine.kext", "/tmp/p2.txt", "same primitive, no conversion")
	if e := ListEscalations("open")[0]; e.Stage != StagePrimitive || e.AttemptsSinceProgress != 1 {
		t.Fatalf("repeat hold on a primitive row: stage=%s asp=%d, want primitive/1", e.Stage, e.AttemptsSinceProgress)
	}
}
