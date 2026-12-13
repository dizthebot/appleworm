package learning

import "testing"

// RED (2026-12-13): verify-vm run-slot contention was typed tart-vm (or an unknown subtype), so each
// contention hit parked the lead and counted a no-progress attempt; past the fleet-delta bound a live
// conversion stayed parked for the 7-day re-probe window although the slot freed itself within the hour.
func TestRunSlotContentionNeverParksOrCountsAsAttempt(t *testing.T) {
	SetDataRoot(t.TempDir())
	writeEscalations(map[string]Escalation{
		"converting": {LeadKey: "converting", Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: 100,
			Attempts: 20, AttemptsSinceProgress: 20, LastAttemptUnix: 500, NextMutation: "run orch_v2 in gui-victim"},
	})
	ParkEscalationPreTargetAttempt(AttemptResult{Lead: "converting", PreTargetBlocked: true, PreTargetBlockedSet: true,
		FailureSubtype: TartRunSlotSubtype, Note: "verify-vm run-slot contention: tart fleet full"})
	e := readEscalations()["converting"]
	if e.PreTargetBlocked || e.ResourceBlockerSubtype != "" {
		t.Fatalf("run-slot contention must not park the lead: %+v", e)
	}
	if e.Attempts != 20 || e.AttemptsSinceProgress != 20 || e.LastAttemptUnix != 500 {
		t.Fatalf("run-slot contention is not an attempt on the target: %+v", e)
	}
	if e.NextMutation != "run orch_v2 in gui-victim" {
		t.Fatalf("contention must not overwrite the lead's planned mutation: %+v", e)
	}
	// Control: a real tart-vm failure on a registered base still parks and counts.
	ParkEscalationPreTargetAttempt(AttemptResult{Lead: "converting", PreTargetBlocked: true, PreTargetBlockedSet: true,
		FailureSubtype: "tart-vm"})
	e = readEscalations()["converting"]
	if !e.PreTargetBlocked || e.ResourceBlockerSubtype != "tart-vm" || e.AttemptsSinceProgress != 21 {
		t.Fatalf("a real tart-vm pre-target failure must still park and count: %+v", e)
	}
}

func TestRunSlotContentionIsAdmissionNeverAResourceAbsence(t *testing.T) {
	if !AdmissionContentionSubtype(" Tart-Run-Slot ") || AdmissionContentionSubtype("tart-vm") || AdmissionContentionSubtype("") {
		t.Fatal("only the typed run-slot subtype is admission contention")
	}
	if ResourceAbsenceClass(TartRunSlotSubtype) != "" || feedbackExternalBlockerSubtype(TartRunSlotSubtype) {
		t.Fatal("run-slot contention must never be a typed resource absence")
	}
	m := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: 100}}
	row := FeedbackRecord{Kind: "observation", Lead: "lead-x", FailureClass: "transient-infra", FailureSubtype: TartRunSlotSubtype,
		NextAction: "retry-later", Unix: 200}
	if applyFeedbackEscalationResourceStateLocked(m, row, false) || m["lead-x"].PreTargetBlocked {
		t.Fatalf("a run-slot contention feedback row must not park the escalation: %+v", m["lead-x"])
	}
}
