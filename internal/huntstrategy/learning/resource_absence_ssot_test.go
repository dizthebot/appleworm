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

func hostExactAbsenceRow(unix int64, hostBuild, required string) FeedbackRecord {
	r := labBaseAbsentRow(unix)
	r.RequiredBuild, r.RequiredBase = required, ""
	if hostBuild != "" {
		r.HostEnv = &HostEnv{Build: hostBuild}
	}
	return r
}

func TestLabBaseAbsentParkRecordsTheParkingRowsHostBuild(t *testing.T) {
	m := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: 100}}
	if !applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(200, "26C5035r", "26C5035r"), false) {
		t.Fatal("a lab-base-absent observation must park the escalation")
	}
	if got := m["lead-x"].RequiredHostBuild; got != "26C5035r" {
		t.Fatalf("park must record the parking row's host build, got %q", got)
	}
	noHost := map[string]Escalation{"lead-y": {LeadKey: "lead-y", Status: StatusOpen, OpenedUnix: 100}}
	r := hostExactAbsenceRow(200, "", "26C5035r")
	r.Lead = "lead-y"
	applyFeedbackEscalationResourceStateLocked(noHost, r, false)
	if got := noHost["lead-y"].RequiredHostBuild; got != "" {
		t.Fatalf("a row without HostEnv must leave RequiredHostBuild empty, got %q", got)
	}
}

func TestLabBaseParkClearedWithItsDemandDropsRequiredHostBuild(t *testing.T) {
	m := map[string]Escalation{"lead-x": {LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100}}
	applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(200, "26C5035r", "26C5035r"), false)
	clear := hostExactAbsenceRow(300, "26C5035r", "26C5035r")
	clear.ResourceDelta = true
	clear.Outcome = "hold"
	applyFeedbackEscalationResourceStateLocked(m, clear, false)
	if e := m["lead-x"]; e.PreTargetBlocked || e.RequiredHostBuild != "" || e.RequiredBuild != "" {
		t.Fatalf("a released park must drop its typed demand and host build: %+v", e)
	}
}

func TestLabBaseParkRegisteredHonorsHostExactSupersession(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26A5425a")
	superseded := Escalation{RequiredBuild: "26C5035r", RequiredHostBuild: "26C5035r"}
	if !labBaseParkRegistered(superseded) {
		t.Fatal("a host-exact park must be re-admitted once the live host runs another build with a registered base")
	}
	specific := Escalation{RequiredBuild: "25G76", RequiredHostBuild: "26A5425a"}
	if labBaseParkRegistered(specific) {
		t.Fatal("a specific requirement (host build != required build) must stay parked")
	}
	legacy := Escalation{RequiredBuild: "26C5035r"}
	if labBaseParkRegistered(legacy) {
		t.Fatal("a legacy park with no RequiredHostBuild must behave as before (stay parked)")
	}
}

func TestLabBaseParkHostExactStaysParkedWhileLiveHostBaseUnregistered(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26C5056a") // host moved, no base registered for it
	if labBaseParkRegistered(Escalation{RequiredBuild: "26C5035r", RequiredHostBuild: "26C5035r"}) {
		t.Fatal("no registered base for the live host build: park must stay")
	}
}

// Legacy open parks have no RequiredHostBuild. Historical replay of their parking row backfills it,
// even when the lead was attempted after the row (the attempt guard must not block a pure backfill).
func TestHistoricalReplayBackfillsRequiredHostBuildOnLegacyPark(t *testing.T) {
	legacy := Escalation{LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 300,
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "lab-base-absent", RequiredBuild: "26C5035r"}
	m := map[string]Escalation{"lead-x": legacy}
	if !applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(200, "26C5035r", "26C5035r"), true) {
		t.Fatal("replay must backfill the host build on a legacy lab-base-absent park")
	}
	e := m["lead-x"]
	if e.RequiredHostBuild != "26C5035r" || !e.PreTargetBlocked || e.LastAttemptUnix != 300 {
		t.Fatalf("backfill must set only RequiredHostBuild: %+v", e)
	}
	// A row for a different demand never backfills.
	other := map[string]Escalation{"lead-x": legacy}
	if applyFeedbackEscalationResourceStateLocked(other, hostExactAbsenceRow(200, "26A5425a", "25G76"), true) || other["lead-x"].RequiredHostBuild != "" {
		t.Fatalf("a row with a different RequiredBuild must not backfill: %+v", other["lead-x"])
	}
	// A row without HostEnv leaves the park untouched (no supersession).
	none := map[string]Escalation{"lead-x": legacy}
	if applyFeedbackEscalationResourceStateLocked(none, hostExactAbsenceRow(200, "", "26C5035r"), true) || none["lead-x"].RequiredHostBuild != "" {
		t.Fatalf("a row without a host build must not backfill: %+v", none["lead-x"])
	}
}

func TestHistoricalReplayBackfillLetsASpecificReassertionWin(t *testing.T) {
	// Replay runs oldest-first. A lead parked host-exact on 26C5035r that later re-asserted 26C5035r from a
	// 26C5047e host needs that old build specifically; the older host-exact row must not keep it releasable.
	legacy := Escalation{LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 500,
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "lab-base-absent", RequiredBuild: "26C5035r"}
	m := map[string]Escalation{"lead-x": legacy}
	applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(200, "26C5035r", "26C5035r"), true)
	applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(300, "26C5047e", "26C5035r"), true)
	if got := m["lead-x"].RequiredHostBuild; got != "26C5047e" {
		t.Fatalf("a specific re-assertion must win the backfill, got %q", got)
	}
	// Stable on the next reconcile: replaying the same rows again changes nothing (no ledger rewrite churn).
	if applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(200, "26C5035r", "26C5035r"), true) ||
		applyFeedbackEscalationResourceStateLocked(m, hostExactAbsenceRow(300, "26C5047e", "26C5035r"), true) {
		t.Fatalf("a second replay must be a no-op: %+v", m["lead-x"])
	}
	if e := m["lead-x"]; !e.PreTargetBlocked || e.LastAttemptUnix != 500 || e.RequiredHostBuild != "26C5047e" {
		t.Fatalf("backfill must change only RequiredHostBuild: %+v", e)
	}
}

func TestParkHostBuildMergeIsOrderIndependent(t *testing.T) {
	// A lead first parked from a 26C5047e host needing 26C5056a (specific), then re-parked host-exact once the
	// host itself ran 26C5056a (a row newer than the last attempt). The build is the lead's real requirement, so
	// the specific value holds, and replaying the same rows again must change nothing (no ledger rewrite churn).
	legacy := Escalation{LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 250,
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "lab-base-absent", RequiredBuild: "26C5056a"}
	m := map[string]Escalation{"lead-x": legacy}
	rows := []FeedbackRecord{hostExactAbsenceRow(200, "26C5047e", "26C5056a"), hostExactAbsenceRow(300, "26C5056a", "26C5056a")}
	for _, r := range rows {
		applyFeedbackEscalationResourceStateLocked(m, r, true)
	}
	if got := m["lead-x"].RequiredHostBuild; got != "26C5047e" {
		t.Fatalf("a specific requirement must not be downgraded by a later host-exact row, got %q", got)
	}
	for _, r := range rows {
		if applyFeedbackEscalationResourceStateLocked(m, r, true) {
			t.Fatalf("a second replay must be a no-op, row %d changed: %+v", r.Unix, m["lead-x"])
		}
	}
	// Two specific hosts mean the same thing: the first is kept and a replay is still a no-op.
	m2 := map[string]Escalation{"lead-x": legacy}
	two := []FeedbackRecord{hostExactAbsenceRow(200, "26C5047e", "26C5035r"), hostExactAbsenceRow(240, "26C5056a", "26C5035r")}
	m2["lead-x"] = Escalation{LeadKey: "lead-x", Status: StatusOpen, OpenedUnix: 100, LastAttemptUnix: 500,
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "lab-base-absent", RequiredBuild: "26C5035r"}
	for _, r := range two {
		applyFeedbackEscalationResourceStateLocked(m2, r, true)
	}
	for _, r := range two {
		if applyFeedbackEscalationResourceStateLocked(m2, r, true) {
			t.Fatalf("two specific hosts must not flip-flop on replay: %+v", m2["lead-x"])
		}
	}
	if got := m2["lead-x"].RequiredHostBuild; got != "26C5047e" {
		t.Fatalf("the first specific host must be kept, got %q", got)
	}
}

func TestRefutedHostExactRowReleasesItsOwnLegacyPark(t *testing.T) {
	// FeedbackRecords refutes a host-exact lab-base row on read once the live host moved to a build with a
	// registered base, which routes it to the refuted branch before setState. That branch must still merge the
	// row's host build into the park it describes, or a legacy park is never superseded by the row that parked it.
	writeLabInventory(t)
	pinLiveHostBuild(t, "26A5425a")
	park := Escalation{LeadKey: "lead-x", Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: 100, LastAttemptUnix: 300,
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: "lab-base-absent", RequiredBuild: "26C5035r"}
	row := applyFeedbackCapabilityRefutation(hostExactAbsenceRow(200, "26C5035r", "26C5035r"))
	if row.FailureSubtypeRefuted != "lab-base-absent" {
		t.Fatalf("precondition: the host-exact row must be refuted on read: %+v", row)
	}
	m := map[string]Escalation{"lead-x": park}
	if !applyFeedbackEscalationResourceStateLocked(m, row, true) || m["lead-x"].PreTargetBlocked {
		t.Fatalf("the refuted row is this park's own demand: its host build must let supersession release it: %+v", m["lead-x"])
	}
	// A park a specific row asked for keeps its requirement under the same refuted host-exact row.
	spec := park
	spec.RequiredHostBuild = "26C5047e"
	m2 := map[string]Escalation{"lead-x": spec}
	applyFeedbackEscalationResourceStateLocked(m2, row, true)
	if e := m2["lead-x"]; !e.PreTargetBlocked || e.RequiredHostBuild != "26C5047e" {
		t.Fatalf("a specific requirement must survive a host-exact refutation: %+v", e)
	}
	// A refuted row for ANOTHER demand does not speak for this park.
	other := applyFeedbackCapabilityRefutation(hostExactAbsenceRow(200, "25G76", "25G76"))
	m3 := map[string]Escalation{"lead-x": park}
	applyFeedbackEscalationResourceStateLocked(m3, other, true)
	if e := m3["lead-x"]; !e.PreTargetBlocked || e.RequiredHostBuild != "" {
		t.Fatalf("another demand's refuted row must leave this park untouched: %+v", e)
	}
}
