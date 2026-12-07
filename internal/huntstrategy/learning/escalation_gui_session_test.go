package learning

import "testing"

// verify-vm's boot_timeout carried NO typed resource subtype and the free-text
// next action "fix VM infra", so this projector never fired: the lead re-leased
// straight back into the same deterministic host failure. The typed
// gui-session/retry-later pair verify-vm now emits when the Aqua session is
// absent must park the lead, and must release only on a typed resource delta.
func TestGUISessionAbsenceParksTheLeadUntilAResourceDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("verify-vm-gui", "Kernel", "", "primitive ready")
	OpenPrimitiveEscalation("unrelated-neighbor", "CoreMedia", "", "primitive ready")

	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "verify-vm-gui",
		FailureClass: "transient-infra", FailureSubtype: "gui-session",
		BlockerClass: "external-admission", NextAction: "retry-later",
	})
	got, ok := NextEscalation("w0", 60)
	if ok && got.LeadKey == "verify-vm-gui" {
		t.Fatalf("gui-session absence must park the lead, got %+v", got)
	}
	// Opposite edge: the park is scoped. A neighbouring lead that does not need
	// the GUI session stays runnable.
	if !ok || got.LeadKey != "unrelated-neighbor" {
		t.Fatalf("unrelated lead must stay runnable, got %+v ok=%v", got, ok)
	}

	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "verify-vm-gui",
		FailureSubtype: "gui-session", ResourceDelta: true,
	})
	released, ok := NextEscalation("w1", 60)
	if !ok || released.LeadKey != "verify-vm-gui" {
		t.Fatalf("a typed gui-session delta must release the park, got %+v ok=%v", released, ok)
	}
}

// Must-still-fail: the OLD boot_timeout shape (no typed subtype, free-text next
// action) still parks nothing. This is the defect the verify-vm change routes
// around, and it must stay visible rather than be papered over here.
func TestUntypedBootTimeoutObservationStillParksNothing(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("verify-vm-untyped", "Kernel", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "verify-vm-untyped",
		FailureClass: "transient-infra", NextAction: "fix VM infra",
	})
	got, ok := NextEscalation("w0", 60)
	if !ok || got.LeadKey != "verify-vm-untyped" {
		t.Fatalf("an untyped boot_timeout row parks nothing; got %+v ok=%v", got, ok)
	}
}
