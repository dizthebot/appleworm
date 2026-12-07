package learning

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeAdmissionSnapshot points the lead work root at a temp dir and writes an
// admission-watch snapshot carrying the given measured capability values.
func writeAdmissionSnapshot(t *testing.T, values string) {
	t.Helper()
	leadRootDir := t.TempDir()
	t.Setenv("APPLEWORM_LEAD_WORK_ROOT", leadRootDir)
	path := filepath.Join(leadRootDir, admissionWatchSnapshotRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir snapshot dir: %v", err)
	}
	if err := os.WriteFile(path, []byte(values), 0o644); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	ResetAdmissionCapabilityCache()
	t.Cleanup(ResetAdmissionCapabilityCache)
}

// signingProfilePark is the exact shape the hunter recorded three times for
// quicklook-security-qlgenerator-oob-read-conversion on 2026-08-22.
func signingProfilePark() FeedbackRecord {
	return FeedbackRecord{
		Kind:           "observation",
		Lead:           "quicklook-security-qlgenerator-oob-read-conversion",
		ActionType:     "verify",
		Target:         "security.qlgenerator:_parsedUnicodeStrings",
		Outcome:        "hold",
		OracleResult:   "security find-identity: 0 valid identities found; TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0",
		FailureClass:   "transient-infra",
		FailureSubtype: "signing-profile",
		NextAction:     "retry-later",
	}
}

// RED/GREEN: the measured ad-hoc App-Sandbox producer capability refutes the
// signing-profile blocker, so the row must not park the lead.
func TestCapabilityRefutationClearsFalseSigningProfilePark(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1,"valid_signing_identity_count":0}}`)

	got := applyFeedbackCapabilityRefutation(signingProfilePark())

	if got.FailureSubtype != "" {
		t.Fatalf("refuted subtype must be cleared so no park predicate fires, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefuted != "signing-profile" {
		t.Fatalf("original claim must stay auditable, got %q", got.FailureSubtypeRefuted)
	}
	if got.FailureSubtypeRefutedBy != "adhoc_app_sandbox_producer" {
		t.Fatalf("refuting metric must be named, got %q", got.FailureSubtypeRefutedBy)
	}
	if !got.PreTargetBlockedSet || got.PreTargetBlocked {
		t.Fatalf("refuted row must be explicitly NOT pre-target blocked, set=%v blocked=%v",
			got.PreTargetBlockedSet, got.PreTargetBlocked)
	}
	// The cleared subtype must be invisible to every park predicate that keys off it.
	if feedbackExternalBlockerSubtype(got.FailureSubtype) {
		t.Fatal("refuted subtype must not classify as an external blocker")
	}
	if escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("refuted subtype must not park an escalation on a fleet resource")
	}
}

func TestRecordFeedbackNormalizesReachabilitySubtypeAfterRefutation(t *testing.T) {
	SetDataRoot(t.TempDir())
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1,"valid_signing_identity_count":0}}`)
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "reachability-refuted-signing-profile",
		ActionType:  "verify",
		CheapFilter: "victim route exists",
		Oracle:      "observer",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}

	got, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           "reachability-refuted-signing-profile",
		Outcome:        "hold",
		OracleResult:   "security find-identity: 0 valid identities found; TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0",
		FailureClass:   "reachability-wall",
		FailureSubtype: "signing-profile",
		NextAction:     "pivot",
		MemoryWrite:    "appleworm-mem observe -lead reachability-refuted-signing-profile -outcome hold",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if got.FailureSubtype != "legacy-untyped" {
		t.Fatalf("refuted reachability subtype=%q, want legacy-untyped", got.FailureSubtype)
	}
	if got.FailureSubtypeRefuted != "signing-profile" || got.FailureSubtypeRefutedBy != "adhoc_app_sandbox_producer" {
		t.Fatalf("refutation fields not preserved: %+v", got)
	}
}

// OPPOSITE EDGE 1: while the capability is measured ABSENT the same row is a
// genuine blocker and must still park. This is the behaviour the fix must not break.
func TestCapabilityAbsentStillParksSigningProfile(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":0,"valid_signing_identity_count":0}}`)

	got := applyFeedbackCapabilityRefutation(signingProfilePark())

	if got.FailureSubtype != "signing-profile" {
		t.Fatalf("unrefuted blocker must keep its subtype, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefutedBy != "" {
		t.Fatalf("no refutation may be recorded while the capability is absent, got %q", got.FailureSubtypeRefutedBy)
	}
	if !feedbackExternalBlockerSubtype(got.FailureSubtype) {
		t.Fatal("genuine signing-profile blocker must still classify as external")
	}
	blocked := normalizeFeedbackPreTargetBlocked(got)
	if !blocked.PreTargetBlocked {
		t.Fatal("genuine blocker must still park the lead as pre-target blocked")
	}
}

// OPPOSITE EDGE 2: a subtype with no measured refuting capability keeps its
// unconditional blocker semantics even while other capabilities are positive.
func TestUnmappedSubtypeStillParksWhileOtherCapabilityPresent(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1}}`)

	for _, subtype := range []string{"hardware-absent", "tart-vm", "device-absent"} {
		r := signingProfilePark()
		r.FailureSubtype = subtype
		got := applyFeedbackCapabilityRefutation(r)
		if got.FailureSubtype != subtype {
			t.Fatalf("%s has no refuting capability metric and must stay a blocker, got %q", subtype, got.FailureSubtype)
		}
		if !normalizeFeedbackPreTargetBlocked(got).PreTargetBlocked {
			t.Fatalf("%s must still park the lead", subtype)
		}
	}
}

// OPPOSITE EDGE 3: a resource_delta row carries the subtype as its unpark
// broadcast key. Refuting it would break the release path, so it is never cleared.
func TestResourceDeltaRowKeepsSubtypeForUnparkBroadcast(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1}}`)

	r := FeedbackRecord{
		Kind:           "observation",
		Lead:           "high-reward-recovery:signing-profile-admission",
		FailureClass:   "none",
		FailureSubtype: "signing-profile",
		OracleResult:   "adhoc_app_sandbox_producer=1 (was 0)",
		ResourceDelta:  true,
	}
	got := applyFeedbackCapabilityRefutation(r)
	if got.FailureSubtype != "signing-profile" {
		t.Fatalf("resource_delta subtype is the unpark broadcast key and must survive, got %q", got.FailureSubtype)
	}
	if !escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("resource_delta row must still reach the escalation unpark broadcast")
	}
}

// MISSING-MEASUREMENT EDGE: with no snapshot on disk the loop has measured
// nothing, so it may not refute anything.
func TestAbsentSnapshotRefutesNothing(t *testing.T) {
	leadRootDir := t.TempDir()
	t.Setenv("APPLEWORM_LEAD_WORK_ROOT", leadRootDir)
	ResetAdmissionCapabilityCache()
	t.Cleanup(ResetAdmissionCapabilityCache)

	if metric, refuted := ResourceSubtypeRefutedByMeasuredCapability("signing-profile"); refuted {
		t.Fatalf("absent measurement must not refute a blocker, got metric %q", metric)
	}
	got := applyFeedbackCapabilityRefutation(signingProfilePark())
	if got.FailureSubtype != "signing-profile" {
		t.Fatalf("unmeasured blocker must stay parked, got %q", got.FailureSubtype)
	}
}

// An ACTION row is a plan, not an observed blocker, and must never be rewritten.
func TestActionRowIsNeverRefuted(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1}}`)

	r := signingProfilePark()
	r.Kind = "action"
	got := applyFeedbackCapabilityRefutation(r)
	if got.FailureSubtype != "signing-profile" {
		t.Fatalf("action row must be untouched, got %q", got.FailureSubtype)
	}
}

// producerAbsentParkWithLaunchEvidence is the exact shape the hunter recorded at
// 2026-08-23T03:28Z for quicklook-security-qlgenerator-oob-read-conversion: a
// host-absence blocker filed in the same row that reports the producer launched.
func producerAbsentParkWithLaunchEvidence() FeedbackRecord {
	return FeedbackRecord{
		Kind:           "observation",
		Lead:           "quicklook-security-qlgenerator-oob-read-conversion",
		ActionType:     "verify",
		Target:         "security.qlgenerator:_parsedUnicodeStrings",
		Outcome:        "hold",
		OracleResult:   "adhoc_app_sandbox_producer=1 adhoc_app_sandbox_producer_launch=1 adhoc_app_sandbox_producer_launch_verdict=container-minted; TARGET_TRIGGER_SENT=0",
		FailureClass:   "transient-infra",
		FailureSubtype: "producer-absent",
		NextAction:     "retry-later",
	}
}

// RED/GREEN: a blocker contradicted by its own launch measurement must not park
// the lead on a fleet resource it demonstrably has.
func TestSelfContradictedProducerBlockerIsRefuted(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":0,"valid_signing_identity_count":0}}`)

	got := applyFeedbackCapabilityRefutation(producerAbsentParkWithLaunchEvidence())

	if got.FailureSubtype != "" {
		t.Fatalf("self-contradicted blocker must be cleared, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefuted != "producer-absent" {
		t.Fatalf("original claim must stay auditable, got %q", got.FailureSubtypeRefuted)
	}
	if got.FailureSubtypeRefutedBy != "adhoc_app_sandbox_producer_launch" {
		t.Fatalf("refuting measurement must be named, got %q", got.FailureSubtypeRefutedBy)
	}
	if escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("refuted subtype must not park an escalation on a fleet resource")
	}
}

// OPPOSITE EDGE: verdict=refused is the ONE verdict that names an absent host
// capability, so that row must still park exactly as before.
func TestRefusedProducerVerdictStillParks(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":0,"valid_signing_identity_count":0}}`)
	record := producerAbsentParkWithLaunchEvidence()
	record.OracleResult = "adhoc_app_sandbox_producer=1 adhoc_app_sandbox_producer_launch=0 adhoc_app_sandbox_producer_launch_verdict=refused; TARGET_TRIGGER_SENT=0"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "producer-absent" {
		t.Fatalf("refused verdict names a real absent capability, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefutedBy != "" {
		t.Fatalf("no refutation may be recorded for a refused verdict, got %q", got.FailureSubtypeRefutedBy)
	}
	if !escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("genuine producer-absent blocker must still park the escalation")
	}
}

// OPPOSITE EDGE: a producer-absent row about an absent staged image carries no
// launch markers and must keep parking, so build-pair blockers are untouched.
func TestStagedImageProducerAbsentStillParks(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1}}`)
	record := producerAbsentParkWithLaunchEvidence()
	record.Lead = "apple-cve-cve-2024-23248-macos-14-4-colorsync"
	record.OracleResult = "exact 23D60/23E214 producer pair absent; TARGET_TRIGGER_SENT=0 GATE0_ARTIFACT=NONE"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "producer-absent" {
		t.Fatalf("staged-image blocker must keep its subtype, got %q", got.FailureSubtype)
	}
	if !escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("staged-image producer-absent must still park the escalation")
	}
}

// OPPOSITE EDGE: an unrelated resource class (a missing peer device) is not
// refuted by a producer that launched.
func TestDeviceAbsentNotRefutedByProducerLaunch(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1}}`)
	record := producerAbsentParkWithLaunchEvidence()
	record.FailureSubtype = "device-absent"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "device-absent" {
		t.Fatalf("device-absent is not refutable by a producer launch, got %q", got.FailureSubtype)
	}
}

// producerLaunchZeroSessionPark is the exact shape the hunter recorded twice on
// 2026-08-23 (quicklook-security-qlgenerator-oob-read-conversion at 03:12Z and
// apple-cve-cve-2026-28930-macos-26-5-spotlight at 03:50Z): the row quotes the
// COLLAPSED `adhoc_app_sandbox_producer_launch=0` metric, drops the structured
// verdict admission-scan always emits beside it, and files a host-absence
// blocker from the collapsed 0.
func producerLaunchZeroSessionPark() FeedbackRecord {
	return FeedbackRecord{
		Kind:           "observation",
		Lead:           "apple-cve-cve-2026-28930-macos-26-5-spotlight",
		ActionType:     "verify",
		Target:         "mdworker_shared",
		Outcome:        "hold",
		OracleResult:   "admission_scan BASELINE_COMPLETE=1 adhoc_app_sandbox_producer=1 adhoc_app_sandbox_producer_launch=0; no container main marker within 20s; TARGET_TRIGGER_SENT=0 CLEANUP_COMPLETE=1",
		FailureClass:   "transient-infra",
		FailureSubtype: "session-absent",
		NextAction:     "retry-later",
	}
}

// RED/GREEN: a host blocker filed from the collapsed launch=0 metric with no
// verdict is not admissible — only verdict=refused names an absent capability.
func TestProducerLaunchZeroWithoutVerdictIsRefuted(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787456708,"values":{"adhoc_app_sandbox_producer":0,"valid_signing_identity_count":0}}`)

	got := applyFeedbackCapabilityRefutation(producerLaunchZeroSessionPark())

	if got.FailureSubtype != "" {
		t.Fatalf("collapsed launch=0 blocker must be cleared, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefuted != "session-absent" {
		t.Fatalf("original claim must stay auditable, got %q", got.FailureSubtypeRefuted)
	}
	if got.FailureSubtypeRefutedBy != "adhoc_app_sandbox_producer_launch_verdict" {
		t.Fatalf("refuting measurement must be named, got %q", got.FailureSubtypeRefutedBy)
	}
	if escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("refuted subtype must not park an escalation on a fleet resource")
	}
}

// OPPOSITE EDGE: launch=0 WITH verdict=refused is the one shape that names an
// absent host capability and must keep parking, even under the session subtype.
func TestProducerLaunchZeroRefusedVerdictStillParksSessionAbsent(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787456708,"values":{"adhoc_app_sandbox_producer":0,"valid_signing_identity_count":0}}`)
	record := producerLaunchZeroSessionPark()
	record.OracleResult = "adhoc_app_sandbox_producer=1 adhoc_app_sandbox_producer_launch=0 adhoc_app_sandbox_producer_launch_verdict=refused; TARGET_TRIGGER_SENT=0"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "session-absent" {
		t.Fatalf("refused verdict names a real absent capability, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefutedBy != "" {
		t.Fatalf("no refutation may be recorded for a refused verdict, got %q", got.FailureSubtypeRefutedBy)
	}
	if !escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("genuine session-absent blocker must still park the escalation")
	}
}

// OPPOSITE EDGE: verdict=probe-error means the measurement itself failed, so the
// row is not self-contradicting and must not be rewritten.
func TestProducerLaunchProbeErrorStillParks(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787456708,"values":{"adhoc_app_sandbox_producer":0,"valid_signing_identity_count":0}}`)
	record := producerLaunchZeroSessionPark()
	record.OracleResult = "adhoc_app_sandbox_producer=1 adhoc_app_sandbox_producer_launch=0 adhoc_app_sandbox_producer_launch_verdict=probe-error; TARGET_TRIGGER_SENT=0"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "session-absent" {
		t.Fatalf("probe-error is not a self-contradiction, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefutedBy != "" {
		t.Fatalf("no refutation may be recorded for probe-error, got %q", got.FailureSubtypeRefutedBy)
	}
}

// OPPOSITE EDGE: an unrelated resource class keeps parking even when the row
// happens to quote the producer-launch probe.
func TestDeviceAbsentNotRefutedByCollapsedLaunchZero(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787456708,"values":{"adhoc_app_sandbox_producer":0}}`)
	record := producerLaunchZeroSessionPark()
	record.FailureSubtype = "device-absent"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "device-absent" {
		t.Fatalf("device-absent is not refutable by a producer-launch probe, got %q", got.FailureSubtype)
	}
}

// OPPOSITE EDGE: an ACTION row stays a plan, never rewritten, on this path too.
func TestActionRowWithCollapsedLaunchZeroIsNeverRefuted(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787456708,"values":{"adhoc_app_sandbox_producer":0}}`)
	record := producerLaunchZeroSessionPark()
	record.Kind = "action"

	got := applyFeedbackCapabilityRefutation(record)

	if got.FailureSubtype != "session-absent" {
		t.Fatalf("action row must be untouched, got %q", got.FailureSubtype)
	}
}

// iogpuSessionAbsentParkWithDeniedObserver reproduces the 2026-10-09 IOGPU row:
// a session-absent park whose observer (/bin/ps) was DENIED by the hunt sandbox
// (rc=127), on a host whose GUI session was live. The observer never ran, so it
// never measured a session to be absent.
func iogpuSessionAbsentParkWithDeniedObserver() FeedbackRecord {
	return FeedbackRecord{
		Kind:           "observation",
		Lead:           "research-intel-iogpu-mdsid-datastream-gpuvirtualaddress-write-variants",
		ActionType:     "verify",
		Target:         "com.apple.AGXG17X:AGXCommandQueue::processKernelCommand",
		Outcome:        "hold",
		OracleResult:   "/bin/ps denied Operation not permitted; rc=127; PID1 absent; OBSERVER_READY=0; TARGET_TRIGGER_SENT=0",
		FailureClass:   "transient-infra",
		FailureSubtype: "session-absent",
		NextAction:     "retry-later",
	}
}

func TestSelfContradictedObserverBlockerIsRefuted(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{}}`)

	got := applyFeedbackCapabilityRefutation(iogpuSessionAbsentParkWithDeniedObserver())

	if got.FailureSubtype != "" {
		t.Fatalf("denied-observer session-absent blocker must be cleared, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefuted != "session-absent" {
		t.Fatalf("original claim must stay auditable, got %q", got.FailureSubtypeRefuted)
	}
	if got.FailureSubtypeRefutedBy != "observer-exec-denied" {
		t.Fatalf("refuting reason must be named, got %q", got.FailureSubtypeRefutedBy)
	}
	if !got.PreTargetBlockedSet || got.PreTargetBlocked {
		t.Fatalf("refuted row must be explicitly NOT pre-target blocked, set=%v blocked=%v", got.PreTargetBlockedSet, got.PreTargetBlocked)
	}
	if escalationResourceAbsenceSubtype(got.FailureSubtype) {
		t.Fatal("refuted subtype must not park an escalation on a fleet resource")
	}
}

// BOTH signals are required: observer_armed=0 WITHOUT an exec/permission-denial
// marker can accompany a genuine session absence, so that row must still park.
func TestObserverArmedZeroWithoutDenialStillParks(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{}}`)

	r := iogpuSessionAbsentParkWithDeniedObserver()
	r.OracleResult = "gui/501 not found; OBSERVER_READY=0; observer_armed=0; TARGET_TRIGGER_SENT=0"

	got := applyFeedbackCapabilityRefutation(r)

	if got.FailureSubtype != "session-absent" {
		t.Fatalf("observer_armed=0 alone must not refute a real session absence, got %q", got.FailureSubtype)
	}
}

// Device/hardware absence is EXCLUDED: an observer can legitimately fail to arm
// BECAUSE the device is absent, so a denied observer must not refute it.
func TestDeviceAbsentNotRefutedByObserverDenial(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{}}`)

	r := iogpuSessionAbsentParkWithDeniedObserver()
	r.FailureSubtype = "device-absent"

	got := applyFeedbackCapabilityRefutation(r)

	if got.FailureSubtype != "device-absent" {
		t.Fatalf("device-absent must stay parked under a denied observer, got %q", got.FailureSubtype)
	}
}

// gui-session asserts a SIP-on Tart base reached a live Aqua/console session --
// a claim adhoc_app_sandbox_producer (a bare-metal/SIP-off ad-hoc launch probe)
// says nothing about. It must be refuted only by its own measured capability.
func TestGUISessionNotRefutedByUnrelatedProducerCapability(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1,"adhoc_app_sandbox_producer_launch":1}}`)

	r := signingProfilePark()
	r.FailureSubtype = "gui-session"
	got := applyFeedbackCapabilityRefutation(r)

	if got.FailureSubtype != "gui-session" {
		t.Fatalf("gui-session must not be refuted by an unrelated producer capability, got %q", got.FailureSubtype)
	}
}

func TestGUISessionRefutedByOwnMeasuredAquaCapability(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{}}`)
	if err := RecordGUISessionAquaCapability(true, time.Unix(1787425400, 0)); err != nil {
		t.Fatalf("record gui-session capability: %v", err)
	}

	r := signingProfilePark()
	r.FailureSubtype = "gui-session"
	got := applyFeedbackCapabilityRefutation(r)

	if got.FailureSubtype != "" {
		t.Fatalf("refuted subtype must be cleared, got %q", got.FailureSubtype)
	}
	if got.FailureSubtypeRefutedBy != GUISessionAquaCapabilityMetric {
		t.Fatalf("refuting metric must be named, got %q", got.FailureSubtypeRefutedBy)
	}
	if !got.PreTargetBlockedSet || got.PreTargetBlocked {
		t.Fatalf("refuted row must be explicitly NOT pre-target blocked, set=%v blocked=%v",
			got.PreTargetBlockedSet, got.PreTargetBlocked)
	}
}

// RecordGUISessionAquaCapability writes a file separate from the admission-watch
// scan's own last.json, specifically so a verify-vm Aqua proof can never race or
// clobber the unrelated capability values that admission-watch itself measures.
func TestRecordGUISessionAquaCapabilityDoesNotClobberAdmissionWatchSnapshot(t *testing.T) {
	writeAdmissionSnapshot(t, `{"unix":1787425400,"values":{"adhoc_app_sandbox_producer":1}}`)
	if err := RecordGUISessionAquaCapability(false, time.Unix(1787425401, 0)); err != nil {
		t.Fatalf("record gui-session capability: %v", err)
	}

	values := AdmissionCapabilityValues()
	if values["adhoc_app_sandbox_producer"] != 1 {
		t.Fatalf("writing the gui-session capability must not erase the admission-watch snapshot, got %v", values)
	}
	if values[GUISessionAquaCapabilityMetric] != 0 {
		t.Fatalf("gui-session capability must record its own measured (negative) value, got %v", values)
	}
}
