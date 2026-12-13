package learning

import "testing"

func TestResourceAbsenceClassIsTheSingleSourceForEveryConsumer(t *testing.T) {
	for _, sub := range []string{"producer-absent", "prerequisite-missing", "hardware-absent", "device-absent", "companion-absent",
		"consumer-absent", "session-absent", "gui-session", "signing-profile", "external-admission", "tart-vm", "host-policy",
		"lab-base-absent", "Lab-Base-Absent ", "no-such-subtype", ""} {
		class := ResourceAbsenceClass(sub)
		if got := escalationResourceAbsenceClass(sub); got != class {
			t.Fatalf("escalation class for %q = %q, canonical %q", sub, got, class)
		}
		if got := feedbackExternalBlockerSubtype(sub); got != (class != "") {
			t.Fatalf("feedback external-blocker for %q = %v, canonical class %q", sub, got, class)
		}
	}
	if ResourceAbsenceClass("lab-base-absent") != "runtime-lab" || ResourceAbsenceClass("external-admission") != "runtime-lab" {
		t.Fatal("lab-base-absent and external-admission must be typed runtime-lab resource absences")
	}
}

func labBaseAbsentRow(unix int64) FeedbackRecord {
	return FeedbackRecord{Kind: "observation", Lead: "lead-x", FailureClass: "transient-infra", FailureSubtype: "lab-base-absent",
		NextAction: "retry-later", Unix: unix, RequiredBuild: "26C5056a", RequiredBase: "macos-27.3-26c5056a-sipon"}
}

func TestLabBaseAbsentFeedbackParksEscalationTypedWithItsDemand(t *testing.T) {
	m := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: 100}}
	if !applyFeedbackEscalationResourceStateLocked(m, labBaseAbsentRow(200), false) {
		t.Fatal("a lab-base-absent observation must park the escalation")
	}
	e := m["lead-x"]
	if !e.PreTargetBlocked || e.ResourceBlockerSubtype != "lab-base-absent" || e.RequiredBuild != "26C5056a" || e.RequiredBase != "macos-27.3-26c5056a-sipon" {
		t.Fatalf("park must carry its typed subtype and demand: %+v", e)
	}
}

func TestHistoricalReplayDoesNotParkLeadAttemptedAfterAbsenceRow(t *testing.T) {
	live := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 300}}
	if applyFeedbackEscalationResourceStateLocked(live, labBaseAbsentRow(200), true) || live["lead-x"].PreTargetBlocked {
		t.Fatal("replay must not re-park a live lead attempted after the absence row")
	}
	stale := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 150}}
	if !applyFeedbackEscalationResourceStateLocked(stale, labBaseAbsentRow(200), true) || !stale["lead-x"].PreTargetBlocked {
		t.Fatal("replay must still park a lead whose newest evidence is the absence row")
	}
	untyped := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 300,
		PreTargetBlocked: true, PreTargetBlockedSet: true}}
	if !applyFeedbackEscalationResourceStateLocked(untyped, labBaseAbsentRow(200), true) || untyped["lead-x"].ResourceBlockerSubtype != "lab-base-absent" {
		t.Fatalf("replay must retype an untyped park from its typed absence row: %+v", untyped["lead-x"])
	}
}

func TestReprobeReadmitsLabBaseParkOnlyWhenItsOwnDemandIsRegistered(t *testing.T) {
	ready := parkedRow("lead-ready", "out-of-process", "lab-base-absent", reprobeOld)
	ready.RequiredBuild = "26C5056a"
	waiting := parkedRow("lead-waiting", "out-of-process", "lab-base-absent", reprobeOld)
	waiting.RequiredBuild = "25G76"
	undeclared := parkedRow("lead-undeclared", "out-of-process", "lab-base-absent", reprobeOld)
	// producer launch is negative: the lab-base capability must not borrow a host-wide metric.
	reprobeSetup(t, "0", map[string]Escalation{"lead-ready": ready, "lead-waiting": waiting, "lead-undeclared": undeclared})
	prev := labBaseParkRegistered
	labBaseParkRegistered = func(e Escalation) bool { return e.RequiredBuild == "26C5056a" }
	t.Cleanup(func() { labBaseParkRegistered = prev })
	reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	m := reprobeLedger(t)
	if m["lead-ready"].PreTargetBlocked {
		t.Fatal("a park whose own demanded base is registered must be re-admitted")
	}
	if !m["lead-waiting"].PreTargetBlocked || !m["lead-undeclared"].PreTargetBlocked {
		t.Fatal("parks whose demanded base is absent or undeclared must stay parked")
	}
}

func stubLabBaseRegistered(t *testing.T, build string) {
	t.Helper()
	prev := labBaseDemandRegistered
	labBaseDemandRegistered = func(r FeedbackRecord) bool { return r.RequiredBuild == build }
	t.Cleanup(func() { labBaseDemandRegistered = prev })
}

func TestLabBaseAbsentClaimRefutedOnceItsOwnDemandIsRegistered(t *testing.T) {
	stubLabBaseRegistered(t, "26C5056a")
	row := labBaseAbsentRow(200)
	row.PreTargetBlocked, row.PreTargetBlockedSet = true, true
	got := applyFeedbackCapabilityRefutation(row)
	if got.FailureSubtype != "" || got.FailureSubtypeRefuted != "lab-base-absent" ||
		got.FailureSubtypeRefutedBy != LabBaseRegisteredCapabilityMetric || got.PreTargetBlocked {
		t.Fatalf("registered demand must refute the lab-base-absent claim: %+v", got)
	}
	still := labBaseAbsentRow(200)
	still.RequiredBuild = "25G76"
	if got := applyFeedbackCapabilityRefutation(still); got.FailureSubtype != "lab-base-absent" {
		t.Fatalf("an absent demanded base must stay a lab-base-absent blocker: %+v", got)
	}
}

func TestRefutedLabBaseClaimReleasesOnlyThatLeadsLabBaseOrUntypedPark(t *testing.T) {
	stubLabBaseRegistered(t, "26C5056a")
	refuted := applyFeedbackCapabilityRefutation(labBaseAbsentRow(200))
	m := map[string]Escalation{
		"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, PreTargetBlocked: true, PreTargetBlockedSet: true},
		"lead-y": {LeadKey: "lead-y", Status: StatusOpen, OpenedUnix: 100, PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "gui-session"},
	}
	if !applyFeedbackEscalationResourceStateLocked(m, refuted, true) || m["lead-x"].PreTargetBlocked {
		t.Fatalf("a refuted lab-base claim must release its own lead's untyped park: %+v", m["lead-x"])
	}
	refutedY := refuted
	refutedY.Lead = "lead-y"
	applyFeedbackEscalationResourceStateLocked(m, refutedY, true)
	if !m["lead-y"].PreTargetBlocked || m["lead-y"].ResourceBlockerSubtype != "gui-session" {
		t.Fatalf("a park on another subtype must not be released by a lab-base refutation: %+v", m["lead-y"])
	}
}

func TestHistoricalReplayNeverOverridesANewerAttemptPark(t *testing.T) {
	// The lead's own attempt parked it tart-vm AFTER every feedback row (2026-12-13 tag-writetobuffer case).
	m := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 500,
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "tart-vm"}}
	applyFeedbackEscalationResourceStateLocked(m, labBaseAbsentRow(200), true)
	delta := labBaseAbsentRow(300)
	delta.ResourceDelta = true
	applyFeedbackEscalationResourceStateLocked(m, delta, true)
	if e := m["lead-x"]; !e.PreTargetBlocked || e.ResourceBlockerSubtype != "tart-vm" {
		t.Fatalf("older rows must not retype or release a park recorded by a newer attempt: %+v", e)
	}
	newer := labBaseAbsentRow(600)
	newer.ResourceDelta = true
	applyFeedbackEscalationResourceStateLocked(m, newer, true)
	m["lead-x"] = func(e Escalation) Escalation { e.ResourceBlockerSubtype = "lab-base-absent"; return e }(m["lead-x"])
	applyFeedbackEscalationResourceStateLocked(m, newer, true)
	if m["lead-x"].PreTargetBlocked {
		t.Fatalf("an own-lead delta newer than the last attempt must still release the park: %+v", m["lead-x"])
	}
}

func TestRefutedLabBaseRowDoesNotReleaseAParkWaitingOnAnotherBuild(t *testing.T) {
	stubLabBaseRegistered(t, "26C5056a")
	prev := labBaseParkRegistered
	labBaseParkRegistered = func(e Escalation) bool { return e.RequiredBuild == "26C5056a" }
	t.Cleanup(func() { labBaseParkRegistered = prev })
	refuted := applyFeedbackCapabilityRefutation(labBaseAbsentRow(200))
	m := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, PreTargetBlocked: true,
		PreTargetBlockedSet: true, ResourceBlockerSubtype: "lab-base-absent", RequiredBuild: "25G76"}}
	applyFeedbackEscalationResourceStateLocked(m, refuted, true)
	if !m["lead-x"].PreTargetBlocked {
		t.Fatal("a park whose own demanded build is still absent must stay parked")
	}
}
