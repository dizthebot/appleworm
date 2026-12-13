package learning

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Zero-progress park. Measured on the runtime host: 81 leads with pre_target_blocked=true,
// attempts>=20 and attempts_since_progress==attempts burned 4,582 re-lease attempts that produced
// nothing, and 15 walled leads with no next_mutation kept being served. The park is a DERIVED typed
// state (status, pre_target_blocked, resource_blocker_subtype, attempts_since_progress) so it can
// never go stale and always lifts through an existing typed path.

var persistentParkSubtypes = []string{
	"producer-absent", "prerequisite-missing", "session-absent", "device-absent",
	"companion-absent", "consumer-absent", "hardware-absent", "tart-vm", "gui-session",
}

// zeroProgressRow is a lead as the live ledger reaches it: parked on `subtype` after `attempts`
// attempts that ALL made zero progress (attempts == attempts_since_progress).
func zeroProgressRow(lead, subtype string, attempts int) Escalation {
	return Escalation{
		LeadKey: lead, Surface: "QL", Stage: StagePrimitive, Status: StatusOpen, Evidence: "e",
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: subtype,
		Attempts: attempts, AttemptsSinceProgress: attempts, LastAttemptUnix: 1, OpenedUnix: 1,
	}
}

func TestEscalationZeroProgressParkCoversPersistentSubtypes(t *testing.T) {
	t.Setenv(EscalationParkAfterEnv, "")
	now := time.Now().Unix()
	for _, subtype := range persistentParkSubtypes {
		parked := zeroProgressRow("lead-"+subtype, subtype, 20)
		if !EscalationZeroProgressParked(parked) {
			t.Fatalf("%s at attempts_since_progress=20 must be parked", subtype)
		}
		if escalationImmediatelyEligible(parked, now) {
			t.Fatalf("%s parked lead must not be eligible for re-lease", subtype)
		}
		young := zeroProgressRow("lead-"+subtype, subtype, 19)
		if EscalationZeroProgressParked(young) {
			t.Fatalf("%s at attempts_since_progress=19 is below the park budget and must not be parked", subtype)
		}
	}
}

func TestEscalationZeroProgressParkLeavesNonPersistentBlockersAlone(t *testing.T) {
	t.Setenv(EscalationParkAfterEnv, "")
	// Every transient class and the two refutable/self-inflicted subtypes keep re-leasing: they
	// clear on their own, so a timer-driven retry is legitimate, not churn.
	for _, subtype := range []string{"signing-profile", "host-policy", "", "transient-infra", "hunter-timeout", "slack-webhook", "provider-cap"} {
		e := zeroProgressRow("lead-nonpersistent", subtype, 500)
		if EscalationZeroProgressParked(e) {
			t.Fatalf("subtype %q is not a persistent external blocker and must not be parked", subtype)
		}
	}
	// A persistent subtype without the pre-target block is not a park either: the loop is not
	// being stopped before the target, so the lead is making real attempts.
	notBlocked := zeroProgressRow("lead-unblocked", "gui-session", 500)
	notBlocked.PreTargetBlocked = false
	if EscalationZeroProgressParked(notBlocked) {
		t.Fatal("a lead that is not pre-target-blocked must not be parked")
	}
	for _, status := range []EscStatus{StatusCaptured, StatusSubmitted} {
		finished := zeroProgressRow("lead-finished", "gui-session", 500)
		finished.Status = status
		if EscalationZeroProgressParked(finished) {
			t.Fatalf("a %s lead is finished work, not a park", status)
		}
	}

	// And the lead really is served: a transient-class lead past its stale cooldown, with no typed
	// resource blocker and no pre-target block, is still handed out by the scheduler.
	SetDataRoot(t.TempDir())
	writeEscalations(map[string]Escalation{
		"transient": {LeadKey: "transient", Surface: "QL", Stage: StagePrimitive, Status: StatusOpen, Evidence: "e",
			Attempts: 500, AttemptsSinceProgress: 500, LastAttemptUnix: time.Now().Unix() - 30*86400},
	})
	if got, ok := NextEscalation("w1", 60); !ok || got.LeadKey != "transient" {
		t.Fatalf("a non-persistent no-progress lead must keep re-leasing after its cooldown, got %v %v", got.LeadKey, ok)
	}
}

func TestEscalationParkAfterEnvOverridesDefault(t *testing.T) {
	t.Setenv(EscalationParkAfterEnv, "")
	if got := EscalationParkAfter(); got != 20 {
		t.Fatalf("default park budget = %d, want 20", got)
	}
	// An invalid or non-positive value must fall back to the default instead of silently
	// disabling the park.
	for _, bad := range []string{"0", "-3", "abc", " "} {
		t.Setenv(EscalationParkAfterEnv, bad)
		if got := EscalationParkAfter(); got != 20 {
			t.Fatalf("%q: park budget = %d, want the default 20", bad, got)
		}
	}
	t.Setenv(EscalationParkAfterEnv, "5")
	if got := EscalationParkAfter(); got != 5 {
		t.Fatalf("env override = %d, want 5", got)
	}
	if !EscalationZeroProgressParked(zeroProgressRow("lead", "tart-vm", 5)) {
		t.Fatal("attempts_since_progress=5 must park once the budget is lowered to 5")
	}
	if EscalationZeroProgressParked(zeroProgressRow("lead", "tart-vm", 4)) {
		t.Fatal("attempts_since_progress=4 is under a budget of 5")
	}
}

func TestEscalationWalledWithoutNextMutationNeverReleases(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	base := Escalation{Surface: "QL", Stage: StagePrimitive, Status: StatusWalled, Evidence: "e", LastAttemptUnix: now - 30*86400}
	hard := base
	hard.LeadKey, hard.WallReason = "walled-hard", "hard_wall: primitive=x; flag=y; failed=z; alternate=a; root_cause=b"
	hinted := base
	hinted.LeadKey, hinted.WallReason, hinted.NextMutation = "walled-hinted", hard.WallReason, "retry with the new mediator"
	spaces := base
	spaces.LeadKey, spaces.WallReason, spaces.NextMutation = "walled-blank-hint", hard.WallReason, "  \t "
	backlog := base
	backlog.LeadKey, backlog.WallReason = "walled-backlog", autoBacklogDeferReason
	quarantine := base
	quarantine.LeadKey, quarantine.WallReason = "walled-quarantine", autoQuarantineReason
	open := base
	open.LeadKey, open.Status = "open-lead", StatusOpen
	writeEscalations(map[string]Escalation{
		"walled-hard": hard, "walled-hinted": hinted, "walled-blank-hint": spaces,
		"walled-backlog": backlog, "walled-quarantine": quarantine, "open-lead": open,
	})

	for _, e := range []Escalation{hard, hinted, spaces, backlog, quarantine} {
		if escalationImmediatelyEligible(e, now) {
			t.Fatalf("%s: a walled row must never be eligible for re-lease", e.LeadKey)
		}
	}
	for i := 0; i < 8; i++ {
		got, ok := NextEscalation(fmt.Sprintf("w%d", i), 60)
		if !ok {
			break
		}
		if got.Status != StatusOpen {
			t.Fatalf("NextEscalation handed out a %s row: %s", got.Status, got.LeadKey)
		}
	}

	withholds := EscalationQueueWithholds(now)
	for _, key := range []string{"walled-hard", "walled-blank-hint"} {
		w, ok := withholds[key]
		if !ok || w.Kind != EscalationWithholdTerminalWall {
			t.Fatalf("%s: walled with no pending next mutation must be a terminal withhold, got %+v ok=%v", key, w, ok)
		}
	}
	// Opposite edges: a wall that still carries a next mutation, the two loop-authored
	// administrative sentinels while the normalizer would reopen them (a backlog defer always; a
	// quarantine when no confirmed finding contradicts it, here an empty finding index), and an
	// open lead are NOT terminal.
	for _, key := range []string{"walled-hinted", "walled-backlog", "walled-quarantine", "open-lead"} {
		if w, ok := withholds[key]; ok {
			t.Fatalf("%s must not be withheld as a terminal wall, got %+v", key, w)
		}
	}
}

// A quarantine is reopened only when it is demonstrably wrong (administrativeParkContradicted). Once the
// finding ledger is non-empty and nothing backs the row, the quarantine stays walled -- the same
// predicate ReconcileEscalationAliases applies -- and the row is as terminal as a hard wall. A primitive
// conversion lead is never an orphan, so its quarantine is repaired to open and stays served.
func TestEscalationQuarantineIsTerminalOnlyWhenTheNormalizerLeavesItWalled(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	writeConfirmedFindingFixture(t, "some-other-lead")
	orphan := Escalation{LeadKey: "orphan-quarantine", Surface: "QL", Stage: StageArtifact, Status: StatusWalled, Evidence: "e",
		WallReason: autoQuarantineReason, Attempts: 30, AttemptsSinceProgress: 30, LastAttemptUnix: now - 86400}
	primitive := orphan
	primitive.LeadKey, primitive.Stage = "primitive-quarantine", StagePrimitive
	backed := orphan
	backed.LeadKey = "some-other-lead"
	writeEscalations(map[string]Escalation{
		"orphan-quarantine": orphan, "primitive-quarantine": primitive, "some-other-lead": backed,
	})
	active := activeFindingIdentities()
	if active.empty() {
		t.Fatal("setup: the finding ledger must be non-empty")
	}
	if !escalationTerminalWall(orphan, active) {
		t.Fatal("a genuinely orphaned quarantine stays walled and is terminal")
	}
	for _, e := range []Escalation{primitive, backed} {
		if escalationTerminalWall(e, active) {
			t.Fatalf("%s: the normalizer reopens this quarantine, so it is not terminal", e.LeadKey)
		}
	}
	withholds := EscalationQueueWithholds(now)
	if w, ok := withholds["orphan-quarantine"]; !ok || w.Kind != EscalationWithholdTerminalWall {
		t.Fatalf("orphaned quarantine must be a terminal withhold, got %+v ok=%v", w, ok)
	}
	for _, key := range []string{"primitive-quarantine", "some-other-lead"} {
		if _, ok := withholds[key]; ok {
			t.Fatalf("%s must not be withheld", key)
		}
	}
	// The predicate really mirrors the repair: after ReconcileEscalationAliases the repaired rows are
	// open, the orphan is still walled.
	ReconcileEscalationAliases()
	m := readEscalations()
	if m["primitive-quarantine"].Status != StatusOpen || m["some-other-lead"].Status != StatusOpen || m["orphan-quarantine"].Status != StatusWalled {
		t.Fatalf("normalizer disagrees with the withhold predicate: primitive=%s backed=%s orphan=%s",
			m["primitive-quarantine"].Status, m["some-other-lead"].Status, m["orphan-quarantine"].Status)
	}
}

// writeConfirmedFindingFixture banks one non-weak confirmed finding for `lead` so the finding index is
// non-empty and backs only that lead.
func writeConfirmedFindingFixture(t *testing.T, lead string) {
	t.Helper()
	line := fmt.Sprintf(`{"unix":%d,"lead":%q,"surface":"s","strategy":"st","kind":"leak","reward":3,"evidence":"work/x.txt","sig":"leak|lead:%s"}`+"\n",
		time.Now().Unix(), lead, lead)
	if err := os.WriteFile(FindingsFile(), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEscalationQueueWithholdsFoldCaseAndYieldPrefix(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Setenv(EscalationParkAfterEnv, "")
	now := time.Now().Unix()
	// The ledger lower-cases every key (leadKey); the hunter keeps its own spelling.
	writeEscalations(map[string]Escalation{
		"appleraid-var2.8192-live-consumer": zeroProgressRow("appleraid-var2.8192-live-consumer", "consumer-absent", 41),
		"yield:screensharingd-rsa-25g72":    zeroProgressRow("yield:screensharingd-rsa-25g72", "gui-session", 22),
	})
	withholds := EscalationQueueWithholds(now)
	for _, raw := range []string{
		"AppleRAID-var2.8192-live-consumer", "yield:AppleRAID-var2.8192-live-consumer",
		"screensharingd-rsa-25G72", "yield:yield:screensharingd-rsa-25G72",
	} {
		w, ok := withholds[EscalationQueueKey(raw)]
		if !ok || w.Kind != EscalationWithholdZeroProgressPark {
			t.Fatalf("queue spelling %q must resolve to the lower-cased park, got %+v ok=%v", raw, w, ok)
		}
		if w.Reprobe.ResourceDeltaSubtype == "" || !strings.Contains(w.Reason, "reprobe=resource_delta:") {
			t.Fatalf("%q: the park must carry its typed re-probe condition, got %+v", raw, w)
		}
	}
	if got := EscalationQueueKey(" yield:yield:AppleRAID-X-25G72 "); got != "appleraid-x-25g72" {
		t.Fatalf("EscalationQueueKey = %q, want the lower-cased lead with every yield: prefix stripped", got)
	}
}

func TestEscalationQueueWithholdsTerminalWallOutranksPark(t *testing.T) {
	SetDataRoot(t.TempDir())
	parked := zeroProgressRow("twin-lead", "gui-session", 30)
	walled := zeroProgressRow("yield:twin-lead", "gui-session", 30)
	walled.Status, walled.WallReason = StatusWalled, "hard_wall: x"
	walled.PreTargetBlocked, walled.PreTargetBlockedSet, walled.ResourceBlockerSubtype = false, false, ""
	writeEscalations(map[string]Escalation{"twin-lead": parked, "yield:twin-lead": walled})
	for i := 0; i < 30; i++ { // map iteration order is random; the answer must not be
		if w := EscalationQueueWithholds(time.Now().Unix())["twin-lead"]; w.Kind != EscalationWithholdTerminalWall {
			t.Fatalf("run %d: a terminal wall must outrank a park on the same folded key, got %+v", i, w)
		}
	}
}

func TestEscalationParkCarriesTypedReprobeCondition(t *testing.T) {
	cases := []struct {
		subtype, wantMetric string
	}{
		{"producer-absent", resourceReprobeCapabilityMetric},
		{"consumer-absent", resourceReprobeCapabilityMetric},
		{"session-absent", resourceReprobeCapabilityMetric},
		{"gui-session", GUISessionAquaCapabilityMetric},
		{"tart-vm", TartSIPOnGuestExecCapabilityMetric},
		{"hardware-absent", ""},
		{"device-absent", ""},
		{"companion-absent", ""},
		{"prerequisite-missing", ""},
	}
	for _, tc := range cases {
		got, ok := EscalationParkReprobeFor(zeroProgressRow("lead", tc.subtype, 30))
		if !ok || got.ResourceDeltaSubtype != tc.subtype || got.CapabilityMetric != tc.wantMetric {
			t.Fatalf("%s: reprobe = %+v ok=%v, want delta=%s capability=%q", tc.subtype, got, ok, tc.subtype, tc.wantMetric)
		}
		if !strings.HasPrefix(got.String(), "resource_delta:"+tc.subtype) {
			t.Fatalf("%s: String() = %q", tc.subtype, got.String())
		}
	}
	if _, ok := EscalationParkReprobeFor(Escalation{LeadKey: "no-blocker"}); ok {
		t.Fatal("a row with no resource blocker has no park condition")
	}
}

func TestEscalationParkLiftsOnLeadScopedResourceDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Setenv(EscalationParkAfterEnv, "")
	writeEscalations(map[string]Escalation{
		"stuck-lead":   zeroProgressRow("stuck-lead", "gui-session", 40),
		"sibling-lead": zeroProgressRow("sibling-lead", "gui-session", 40),
	})
	// A fleet-wide delta recorded on an UNRELATED lead must not release a lead that already burned
	// repeated no-progress attempts: it consumed its fleet clear and re-derived the same block.
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 200, Kind: "observation", Lead: "verify-vm:macos-27.0-sipon",
		FailureSubtype: "gui-session", ResourceDelta: true,
	})
	for _, key := range []string{"stuck-lead", "sibling-lead"} {
		if !EscalationZeroProgressParked(readEscalations()[key]) {
			t.Fatalf("%s must stay parked after an unrelated fleet delta", key)
		}
	}
	// Its OWN delta proves its instance exists: that is the typed exit.
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 300, Kind: "observation", Lead: "stuck-lead",
		FailureSubtype: "gui-session", ResourceDelta: true,
	})
	m := readEscalations()
	if e := m["stuck-lead"]; EscalationZeroProgressParked(e) || e.PreTargetBlocked || e.ResourceBlockerSubtype != "" {
		t.Fatalf("a lead-scoped resource_delta must lift the park: %+v", e)
	}
	if !EscalationZeroProgressParked(m["sibling-lead"]) {
		t.Fatal("the sibling that recorded no delta of its own must stay parked")
	}
	if _, ok := EscalationQueueWithholds(time.Now().Unix())["stuck-lead"]; ok {
		t.Fatal("a lifted park must leave the queue withhold index")
	}
}

// The ledger lower-cases every key, so the park lands on `appleraid-...` while a feedback observation
// recorded under the hunter's spelling `AppleRAID-...` looked up only the as-typed key and could never
// find the row to unpark it. 180 of 356 distinct observation leads in the local ledger copy are
// mixed-case, so a park with no working exit would have been a permanent wall for half the leads.
func TestEscalationParkLiftsOnMixedCaseLeadResourceDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	writeEscalations(map[string]Escalation{
		"appleraid-var2.8192-live-consumer": zeroProgressRow("appleraid-var2.8192-live-consumer", "consumer-absent", 30),
	})
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 300, Kind: "observation", Lead: "AppleRAID-var2.8192-live-consumer",
		FailureSubtype: "consumer-absent", ResourceDelta: true,
	})
	if e := readEscalations()["appleraid-var2.8192-live-consumer"]; e.PreTargetBlocked || e.ResourceBlockerSubtype != "" {
		t.Fatalf("a resource_delta under the hunter's mixed-case spelling must find the lower-cased row: %+v", e)
	}
}

func TestEscalationParkLiftsOnExplicitNotBlockedObservation(t *testing.T) {
	SetDataRoot(t.TempDir())
	writeEscalations(map[string]Escalation{
		"appleraid-var2.8192-live-consumer": zeroProgressRow("appleraid-var2.8192-live-consumer", "session-absent", 30),
	})
	// The typed assertion that the Apple target executed, recorded under the hunter's spelling.
	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: time.Now().Unix() + 5, Kind: "observation", Lead: "AppleRAID-var2.8192-live-consumer",
		PreTargetBlockedSet: true, PreTargetBlocked: false,
	})
	e := readEscalations()["appleraid-var2.8192-live-consumer"]
	if e.PreTargetBlocked || e.ResourceBlockerSubtype != "" || EscalationZeroProgressParked(e) {
		t.Fatalf("pre_target_blocked=false must lift the park: %+v", e)
	}
}

func TestEscalationParkReturnsViaBoundedReprobeThenReparks(t *testing.T) {
	// producer-absent is covered by the bounded re-probe: once the measured capability is positive
	// the lead is re-admitted for ONE honest retest, then the (still >= budget) park holds again.
	row := parkedRow("reachable-parser:spotlight_importer-foo", "", "producer-absent", reprobeOld)
	row.Attempts, row.AttemptsSinceProgress = 40, 40
	reprobeSetup(t, "1", map[string]Escalation{"reachable-parser:spotlight_importer-foo": row})
	if !EscalationZeroProgressParked(reprobeLedger(t)["reachable-parser:spotlight_importer-foo"]) {
		t.Fatal("setup: the lead must start parked")
	}
	res := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow)
	if len(res.Reprobed) != 1 {
		t.Fatalf("the parked lead must be re-admitted for one retest: %+v", res)
	}
	e := reprobeLedger(t)["reachable-parser:spotlight_importer-foo"]
	if EscalationZeroProgressParked(e) || !escalationImmediatelyEligible(e, reprobeNow) {
		t.Fatalf("re-admitted lead must leave the park and be eligible for its retest: %+v", e)
	}
	// The retest fails again: the park is back immediately (attempts_since_progress is still past
	// the budget), so a lead costs ONE attempt per rot window, not one per cycle.
	ParkEscalationPreTargetAttempt(AttemptResult{
		Lead: "reachable-parser:spotlight_importer-foo", PreTargetBlocked: true, PreTargetBlockedSet: true,
		FailureSubtype: "producer-absent",
	})
	e = reprobeLedger(t)["reachable-parser:spotlight_importer-foo"]
	if !EscalationZeroProgressParked(e) || e.AttemptsSinceProgress != 41 {
		t.Fatalf("a failed retest must re-park the lead at attempts_since_progress=41: %+v", e)
	}
	if again := reprobeAppSandboxResourceParksAt(10, 7, false, reprobeNow+3600); len(again.Reprobed) != 0 {
		t.Fatalf("the re-probe stamp must keep the lead out of the next batch inside the rot window: %+v", again)
	}
}

func TestEscalationParkLiftsOnRealProgress(t *testing.T) {
	SetDataRoot(t.TempDir())
	writeEscalations(map[string]Escalation{"converting": zeroProgressRow("converting", "tart-vm", 40)})
	AdvanceEscalation("converting", "work/leads/converting/evidence/ips.txt")
	e := readEscalations()["converting"]
	if e.AttemptsSinceProgress != 0 || EscalationZeroProgressParked(e) {
		t.Fatalf("real progress resets attempts_since_progress and lifts the park: %+v", e)
	}
}

func TestEscalationResourceLeadKeysFoldCaseWithoutWideningLowercase(t *testing.T) {
	// All-lowercase input keeps exactly the historical key set, in the historical order.
	if got := escalationResourceLeadKeys("some-lead"); strings.Join(got, ",") != "some-lead,yield:some-lead" {
		t.Fatalf("lower-case lead keys changed: %v", got)
	}
	if got := escalationResourceLeadKeys("yield:some-lead"); strings.Join(got, ",") != "yield:some-lead,some-lead" {
		t.Fatalf("lower-case yield: lead keys changed: %v", got)
	}
	got := escalationResourceLeadKeys("AppleRAID-x-25G72")
	want := "AppleRAID-x-25G72,yield:AppleRAID-x-25G72,appleraid-x-25g72,yield:appleraid-x-25g72"
	if strings.Join(got, ",") != want {
		t.Fatalf("mixed-case lead keys = %v, want %s", got, want)
	}
}
