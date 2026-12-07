package learning

import "testing"

// A base-absent park (failure_subtype=tart-vm, retry-later) recorded while the
// IPSW packer had not yet produced the image must stay visible to the admission
// layer until a typed resource_delta announces the base arrived. This is the
// exact deadlock that kept M2 Tart VM health red for 61h on 2026-10-29: once the
// base was rebuilt nothing auto-cleared the park, so the health-watchdog smoke
// was refused at admission forever. LeadResourceParkSubtype is what lets the
// smoke detect the stale park and self-clear it; it must mirror the admission
// scan exactly, including the un-park on resource_delta.
func TestLeadResourceParkSubtypeReportsTartVMParkUntilDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	lead := "verify-vm:macos-27.2-26b118-sipon"
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind: "action", Lead: lead, ActionType: "verify",
		CheapFilter: "typed inventory checked", Oracle: "lab inventory",
	})
	if err != nil {
		t.Fatalf("record action: %v", err)
	}
	// Base-absent park. No RequiredBuild, so it stays tart-vm (not retyped to
	// lab-base-absent) and parks the lead.
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind: "observation", ID: action.ID, Lead: lead, ActionType: "verify",
		Outcome: "hold", OracleResult: "tart clone failed: base does not exist",
		FailureClass: "transient-infra", FailureSubtype: "tart-vm",
		NextAction: "retry-later", MemoryWrite: "appleworm-mem feedback observation -lead " + lead,
	}); err != nil {
		t.Fatalf("record base-absent park: %v", err)
	}

	subtype, parked := LeadResourceParkSubtype(lead, "verify")
	if !parked || subtype != "tart-vm" {
		t.Fatalf("expected the lead parked by tart-vm, got subtype=%q parked=%v", subtype, parked)
	}

	// A non-parking action type is never blocked.
	if subtype, parked := LeadResourceParkSubtype(lead, "package"); parked {
		t.Fatalf("package action type must not be parked, got subtype=%q", subtype)
	}

	// A typed resource_delta announces the base arrived and un-parks the lead.
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind: "observation", Lead: lead, ActionType: "verify",
		Outcome: "runnable", OracleResult: "resource arrived: base present in tart list",
		FailureClass: "none", FailureSubtype: "tart-vm", NextAction: "extend",
		ResourceDelta: true, MemoryWrite: "appleworm-mem workspace -fact tart base present",
	}); err != nil {
		t.Fatalf("record resource delta: %v", err)
	}
	if subtype, parked := LeadResourceParkSubtype(lead, "verify"); parked {
		t.Fatalf("resource_delta must clear the park, still parked by %q", subtype)
	}
}

// ParkedTartBaseAbsenceLeads enumerates the leads whose newest observation is an un-cleared
// tart-vm base-absent park, so the provenance sweep and the admission gate agree on which leads
// are parked. It must exclude a park already cleared by a resource_delta and a non-base
// (gui-session) park that base provenance cannot speak to.
func TestParkedTartBaseAbsenceLeadsListsUnclearedParks(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	park := func(lead, subtype string) {
		action, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind: "action", Lead: lead, ActionType: "verify",
			CheapFilter: "typed inventory checked", Oracle: "lab inventory",
		})
		if err != nil {
			t.Fatalf("record action %s: %v", lead, err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind: "observation", ID: action.ID, Lead: lead, ActionType: "verify",
			Outcome: "hold", OracleResult: "tart clone failed: base does not exist",
			FailureClass: "transient-infra", FailureSubtype: subtype, NextAction: "retry-later",
			MemoryWrite: "appleworm-mem feedback observation -lead " + lead,
		}); err != nil {
			t.Fatalf("park %s: %v", lead, err)
		}
	}
	park("verify-vm:macos-27.2-26b118-sipon", "tart-vm")
	park("verify-vm:macos-27.3-26c5035r-sipon", "tart-vm")
	park("verify-vm:macos-27.2-26b118-sipoff", "gui-session") // not a base park -> excluded

	got := ParkedTartBaseAbsenceLeads()
	want := map[string]bool{
		"verify-vm:macos-27.2-26b118-sipon":   true,
		"verify-vm:macos-27.3-26c5035r-sipon": true,
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d tart-vm parked leads, got %v", len(want), got)
	}
	for _, l := range got {
		if !want[l] {
			t.Fatalf("unexpected lead %q (gui-session park must be excluded): %v", l, got)
		}
	}

	// A resource_delta on one base must drop it from the list (mirrors the admission un-park).
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind: "observation", Lead: "verify-vm:macos-27.3-26c5035r-sipon", ActionType: "verify",
		Outcome: "runnable", FailureClass: "none", FailureSubtype: "tart-vm", NextAction: "extend",
		ResourceDelta: true, OracleResult: "resource arrived: base present",
		MemoryWrite: "appleworm-mem workspace -fact tart base present",
	}); err != nil {
		t.Fatalf("delta: %v", err)
	}
	got = ParkedTartBaseAbsenceLeads()
	if len(got) != 1 || got[0] != "verify-vm:macos-27.2-26b118-sipon" {
		t.Fatalf("after delta expected only the 26b118 park, got %v", got)
	}
}
