package learning

import (
	"os"
	"testing"
)

// seedUnrelatedConfirmedFinding makes activeFindingIdentities() non-empty with a finding that backs
// none of the rows under test (an empty identity set short-circuits reconcile entirely).
func seedUnrelatedConfirmedFinding(t *testing.T) {
	t.Helper()
	raw := `{"unix":2,"surface":"fuzz:exr","strategy":"dimprod","kind":"crash","reward":5,"far":"0x12340000","sig":"crash"}`
	if err := os.WriteFile(FindingsFile(), []byte(raw+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func escalationRowForTest(t *testing.T, key string) Escalation {
	t.Helper()
	var e Escalation
	var ok bool
	withEscalationLock(func() { e, ok = readEscalations()[key] })
	if !ok {
		t.Fatalf("escalation %q missing", key)
	}
	return e
}

func setEscalationWallForTest(t *testing.T, key, reason string) {
	t.Helper()
	withEscalationLock(func() {
		m := readEscalations()
		e, ok := m[key]
		if !ok {
			t.Fatalf("escalation %q missing", key)
		}
		e.Status = StatusWalled
		e.WallReason = reason
		m[key] = e
		writeEscalations(m)
	})
}

// The 2026-11-05 proven-boundary depth lane opens StageBoundary rows that are BY DESIGN not yet backed
// by a confirmed finding. Reconcile exempted only StagePrimitive, so every boundary row was quarantined
// on the next overseer pass (live 2026-12-13: 197/200 boundary rows walled "quarantined: no active
// confirmed finding", 128 of them within an hour of opening).
func TestReconcileKeepsUnbackedBoundaryEscalationOpen(t *testing.T) {
	SetDataRoot(t.TempDir())
	seedUnrelatedConfirmedFinding(t)
	OpenBoundaryEscalation("bq-boundary", "daemon surface", evidenceFile(t, "b.txt"), "uid-501 -> root over the socket", "enumerate sibling opnums")
	if n := ReconcileEscalationsWithFindings(); n != 0 {
		t.Fatalf("reconcile walled %d row(s), want 0: a proven boundary is not finding-backed by design", n)
	}
	if e := escalationRowForTest(t, "bq-boundary"); e.Status != StatusOpen {
		t.Fatalf("boundary row status=%s reason=%q, want open", e.Status, e.WallReason)
	}
}

func TestReconcileStillQuarantinesUnbackedArtifactEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	seedUnrelatedConfirmedFinding(t)
	OpenEscalation("bq-orphan-artifact", "orphan:surface", "0x41414141", evidenceFile(t, "a.txt"))
	if n := ReconcileEscalationsWithFindings(); n != 1 {
		t.Fatalf("reconcile walled %d row(s), want 1", n)
	}
	if e := escalationRowForTest(t, "bq-orphan-artifact"); e.Status != StatusWalled || e.WallReason != autoQuarantineReason {
		t.Fatalf("artifact row status=%s reason=%q, want walled %q", e.Status, e.WallReason, autoQuarantineReason)
	}
}

func TestRepairWrongfulWallsReopensQuarantinedBoundaryRow(t *testing.T) {
	SetDataRoot(t.TempDir())
	seedUnrelatedConfirmedFinding(t)
	OpenBoundaryEscalation("bq-quarantined", "daemon surface", evidenceFile(t, "b.txt"), "uid-501 -> root over the socket", "enumerate sibling opnums")
	setEscalationWallForTest(t, "bq-quarantined", autoQuarantineReason)
	if n := RepairWrongfulWalls(); n != 1 {
		t.Fatalf("repaired %d row(s), want 1", n)
	}
	e := escalationRowForTest(t, "bq-quarantined")
	if e.Status != StatusOpen || e.WallReason != "" || e.Stage != StageBoundary {
		t.Fatalf("row after repair: status=%s reason=%q stage=%s, want open boundary row with no wall reason", e.Status, e.WallReason, e.Stage)
	}
}

func TestRepairWrongfulWallsLeavesRootCausedBoundaryWall(t *testing.T) {
	SetDataRoot(t.TempDir())
	seedUnrelatedConfirmedFinding(t)
	OpenBoundaryEscalation("bq-hardwall", "daemon surface", evidenceFile(t, "b.txt"), "uid-501 -> root over the socket", "enumerate sibling opnums")
	setEscalationWallForTest(t, "bq-hardwall", "hard_wall:primitive=none root_cause=every opnum validates its length field")
	if n := RepairWrongfulWalls(); n != 0 {
		t.Fatalf("repaired %d row(s), want 0", n)
	}
	if e := escalationRowForTest(t, "bq-hardwall"); e.Status != StatusWalled {
		t.Fatalf("root-caused boundary wall reopened: status=%s", e.Status)
	}
}
