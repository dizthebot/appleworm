package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLeadKeySlug(t *testing.T) {
	if got := leadKey(AttemptResult{Lead: "usdz-quadindex"}); got != "usdz-quadindex" {
		t.Fatalf("explicit lead: got %q", got)
	}
	if got := leadKey(AttemptResult{Surface: "fuzz:EXR Decode"}); got != "fuzz-exr-decode" {
		t.Fatalf("slug(surface): got %q", got)
	}
}

func TestOpenEscalationIdempotent(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-a", "fuzz:exr", "0xdead", "/tmp/a.ips")
	OpenEscalation("lead-a", "fuzz:exr", "0xdead", "/tmp/a.ips") // second open is a no-op
	open := ListEscalations("open")
	if len(open) != 1 {
		t.Fatalf("want 1 open, got %d", len(open))
	}
	e := open[0]
	if e.Stage != StageArtifact || e.Status != StatusOpen || e.FAR != "0xdead" {
		t.Fatalf("bad record: %+v", e)
	}
}

func TestPrimitiveEscalationRejectsMalformedIdentityAndKeepsActionableNeighbor(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	OpenPrimitiveEscalation("__help__", "s", "NONE", autoBacklogDeferReason)
	OpenPrimitiveEscalation("valid-font-parser", "Spotlight Font importer", "NONE", "mutate numTables@0x04 in stock mdworker")

	open := ListEscalations("open")
	if len(open) != 1 || open[0].LeadKey != "valid-font-parser" {
		t.Fatalf("malformed primitive was admitted or valid neighbor was lost: %+v", open)
	}
	got, ok := NextEscalation("checker", 60)
	if !ok || got.LeadKey != "valid-font-parser" {
		t.Fatalf("NextEscalation=%+v ok=%v, want valid neighbor", got, ok)
	}
}

func TestNextEscalationRejectsLegacyMalformedPrimitiveRow(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })
	writeEscalations(map[string]Escalation{
		"__help__": {
			LeadKey: "__help__", Surface: "s", Stage: StagePrimitive, Status: StatusOpen,
			Evidence: "NONE", NextMutation: autoBacklogDeferReason,
		},
	})

	if got, ok := NextEscalation("checker", 60); ok {
		t.Fatalf("legacy malformed primitive was leased: %+v", got)
	}
	if n := ReconcileEscalationsWithFindings(); n != 1 {
		t.Fatalf("reconciled=%d, want malformed legacy row retired", n)
	}
	rows := ListEscalations("walled")
	if len(rows) != 1 || rows[0].WallReason != malformedEscalationReason {
		t.Fatalf("malformed legacy row not retired with typed reason: %+v", rows)
	}
}

func TestListEscalationsRetriesTransientInvalidSnapshot(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot("data/learning") })
	path := filepath.Join(dir, "escalations.json")
	if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = os.WriteFile(path, []byte(`{"lead-a":{"lead_key":"lead-a","surface":"fuzz:exr","stage":"artifact","status":"open","opened_unix":1}}`), 0o644)
	}()
	got := ListEscalations("")
	if len(got) != 1 || got[0].LeadKey != "lead-a" {
		t.Fatalf("transient invalid escalation snapshot returned %+v", got)
	}
}

func TestAdvanceEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-b", "fuzz:exr", "0x41", "/tmp/b.ips")
	AdvanceEscalation("lead-b", "/tmp/b2.ips") // artifact -> control
	e := ListEscalations("open")[0]
	if e.Stage != StageControl {
		t.Fatalf("stage=%v want control", e.Stage)
	}
	if e.AttemptsSinceProgress != 0 {
		t.Fatalf("progress should reset, got %d", e.AttemptsSinceProgress)
	}
	AdvanceEscalation("lead-b", "") // control -> flag
	if ListEscalations("open")[0].Stage != StageFlag {
		t.Fatalf("want flag")
	}
}

func TestCaptureKeepsClimbing(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-c", "targetflag:commpage", "0x41", "/tmp/c.ips")
	// A flag capture is a banked win, but max-impact policy keeps the lead OPEN to pursue PC/RCE.
	CaptureEscalation("lead-c", "/tmp/flag.ips", "FLAG_CAPTURED=commpage-user:x6==target")
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StageFlag {
		t.Fatalf("flag capture must keep the lead open at stage=flag: %+v", open)
	}
	if open[0].AttemptsSinceProgress != 0 {
		t.Fatalf("a capture is progress; counter must reset")
	}
	// Note prose is not a rung signal: a capture whose note claims an RCE chain stays an open flag.
	CaptureEscalation("lead-c", "/tmp/rce.ips", "FLAG_CAPTURED=commpage-user; full RCE chain")
	if open := ListEscalations("open"); len(open) != 1 || open[0].Stage != StageFlag || len(ListEscalations("captured")) != 0 {
		t.Fatalf("a capture note claiming RCE must not stage or close the lead: open=%+v", open)
	}
}

func TestBumpAttempt(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-d", "fuzz:exr", "0x41", "")
	bumpAttempt("lead-d")
	bumpAttempt("lead-d")
	e := ListEscalations("open")[0]
	if e.Attempts != 2 || e.AttemptsSinceProgress != 2 {
		t.Fatalf("attempts=%d sinceProgress=%d want 2/2", e.Attempts, e.AttemptsSinceProgress)
	}
}

func TestNextEscalationSkipsKilledFPExactArmAndKeepsSibling(t *testing.T) {
	SetDataRoot(t.TempDir())
	const (
		deadLead = "ipsw-cross-version-diff:macos:ipswxd-deadbeef"
		liveLead = "ipsw-cross-version-diff:macos:ipswxd-livebeef"
		strategy = "changed-leaf-attribution"
		// CLAUDE.md wall record (c): the disproof and the escalation it parks
		// must name the same build, otherwise the row is a build-bounded HOLD.
		build = "26A5416b"
	)
	Observe(AttemptResult{Lead: liveLead, Surface: "WebKit", Strategy: strategy, Build: build, Outcome: "hold", Primitive: "reached primitive", Evidence: "/tmp/ev.txt", Note: "runtime-positive primitive reached"})
	Observe(AttemptResult{Lead: deadLead, Surface: "WebKit", Strategy: strategy, Build: build, Outcome: "hold", Primitive: "reached primitive", Evidence: "/tmp/ev.txt", Note: "runtime-positive primitive reached"})
	withEscalationLock(func() {
		m := readEscalations()
		live := m[liveLead]
		live.LastProgressUnix = 100
		live.LastAttemptUnix = 100
		m[liveLead] = live
		dead := m[deadLead]
		dead.LastProgressUnix = 200
		dead.LastAttemptUnix = 200
		m[deadLead] = dead
		writeEscalations(m)
	})
	if err := RecordFalsePositive(AttemptResult{
		Lead: deadLead, Surface: "WebKit", Strategy: strategy, Build: build,
	}, "removed guarded IPC schema field", "field and guard were removed together", 4); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}

	got, ok := NextEscalation("tester", 60)
	if !ok {
		t.Fatal("sibling escalation should remain eligible")
	}
	if got.LeadKey == deadLead {
		t.Fatalf("killed-fp lead was leased again: %+v", got)
	}
	if got.LeadKey != liveLead {
		t.Fatalf("NextEscalation lead=%q, want live sibling %q", got.LeadKey, liveLead)
	}
}

func TestDeferStaleBacklogRowsOnlyDefersZeroAttemptNonSubmissionRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	old := now - int64((BacklogDeferStaleThreshold + time.Hour).Seconds())
	m := map[string]Escalation{
		"stale-zero": {
			LeadKey:    "stale-zero",
			Surface:    "surface",
			Stage:      StageArtifact,
			Status:     StatusOpen,
			OpenedUnix: old,
		},
		"attempted": {
			LeadKey:    "attempted",
			Surface:    "surface",
			Stage:      StageArtifact,
			Status:     StatusOpen,
			Attempts:   1,
			OpenedUnix: old,
		},
		"fresh-zero": {
			LeadKey:    "fresh-zero",
			Surface:    "surface",
			Stage:      StageArtifact,
			Status:     StatusOpen,
			OpenedUnix: now,
		},
		"submission-row": {
			LeadKey:    "submissions/package-a",
			Surface:    "submissions/package-a",
			Stage:      StageArtifact,
			Status:     StatusOpen,
			OpenedUnix: old,
		},
	}
	withEscalationLock(func() {
		writeEscalations(m)
	})

	if got := DeferStaleBacklogRows(BacklogDeferStaleThreshold); got != 1 {
		t.Fatalf("deferred rows=%d want 1", got)
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("") {
		rows[row.LeadKey] = row
	}
	if rows["stale-zero"].Status != StatusWalled || rows["stale-zero"].WallReason != autoBacklogDeferReason {
		t.Fatalf("stale zero-attempt row not deferred correctly: %+v", rows["stale-zero"])
	}
	for _, key := range []string{"attempted", "fresh-zero", "submissions/package-a"} {
		if rows[key].Status != StatusOpen {
			t.Fatalf("%s should remain open: %+v", key, rows[key])
		}
	}
}

func TestDeferStaleBacklogRowsRepairsServicedZeroAttemptRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	old := now.Add(-72 * time.Hour).Unix()
	lead := "apple-cve-cve-2026-64749-macos-26-6-kernel"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			lead: {
				LeadKey:          lead,
				Surface:          "variant-diff",
				Stage:            StagePrimitive,
				Status:           StatusOpen,
				OpenedUnix:       old,
				LastProgressUnix: old,
				NextMutation:     autoBacklogDeferReason,
			},
			"genuine-rot": {
				LeadKey:    "genuine-rot",
				Surface:    "variant-diff",
				Stage:      StagePrimitive,
				Status:     StatusOpen,
				OpenedUnix: old,
			},
		})
	})
	RecordOutcome(AttemptResult{Lead: lead, Surface: "variant-diff", Strategy: "disasm-diff", Outcome: "hold"})
	_, err := recordFeedbackForTest(t, FeedbackRecord{
		Unix:             old + 1,
		ID:               lead + "-action",
		Kind:             "action",
		Lead:             lead,
		ActionType:       "diff",
		CheapFilter:      "staged pair present",
		Oracle:           "semantic differ",
		ExpectedArtifact: "mapped leaf or typed hold",
		StopRule:         "fixture action is closed by backlog defer assertion",
	})
	if err != nil {
		t.Fatalf("record feedback action: %v", err)
	}

	if got := DeferStaleBacklogRows(BacklogDeferStaleThreshold); got != 1 {
		t.Fatalf("deferred rows=%d want only genuine rot", got)
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("") {
		rows[row.LeadKey] = row
	}
	if rows[lead].Status != StatusOpen {
		t.Fatalf("serviced lead must stay open: %+v", rows[lead])
	}
	if rows[lead].Attempts == 0 || rows[lead].AttemptsSinceProgress == 0 {
		t.Fatalf("serviced lead counters not repaired: %+v", rows[lead])
	}
	if rows["genuine-rot"].Status != StatusWalled || rows["genuine-rot"].WallReason != autoBacklogDeferReason {
		t.Fatalf("genuine rot not deferred: %+v", rows["genuine-rot"])
	}
}

func TestIsRealHardWall(t *testing.T) {
	good := "FLAG_NOT_CAPTURED=hard_wall:OOB read at ldr; flag=commpage-user value; " +
		"failed=cannot reach a store with attacker value; alternate=tried 2-channel + groomed neighbor; " +
		"root_cause=leaf only loads, the store two insns down never executes after the faulting load"
	if !isRealHardWall(good) {
		t.Fatalf("five-field wall should pass")
	}
	weak := []string{
		"FLAG_NOT_CAPTURED=hard_wall: ran once, probably patched",
		"hard_wall: out of budget this cycle",
		"flag=commpage-user; failed=x; root_cause=y",          // missing hard_wall + primitive + alternate
		"hard_wall:primitive; flag=f; failed=s; root_cause=r", // missing alternate
	}
	for _, w := range weak {
		if isRealHardWall(w) {
			t.Fatalf("weak wall must be rejected: %q", w)
		}
	}
}

func TestWallEscalationKeepsWeakOpen(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-e", "fuzz:exr", "0x41", "")
	if WallEscalation("lead-e", "hard_wall: ran out of time") {
		t.Fatalf("weak wall must return false")
	}
	if len(ListEscalations("open")) != 1 {
		t.Fatalf("weak wall must keep the lead OPEN")
	}
	if ListEscalations("open")[0].AttemptsSinceProgress != 1 {
		t.Fatalf("weak wall must bump the no-progress counter")
	}
	real := "hard_wall:OOB read; flag=commpage-user; failed=no store reached; " +
		"alternate=tried groom + 2ch; root_cause=load faults before any store executes"
	if !WallEscalation("lead-e", real) {
		t.Fatalf("real wall must return true")
	}
	walled := ListEscalations("walled")
	if len(ListEscalations("open")) != 0 || len(walled) != 1 {
		t.Fatalf("real wall must close the lead as walled")
	}
	if !strings.Contains(walled[0].WallReason, "hard_wall:primitive=OOB read;") {
		t.Fatalf("stored wall must canonicalize the implicit primitive field, got %q", walled[0].WallReason)
	}
}

func TestWallEscalationKeepsHardwareStateOnlyWallOpen(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("rapportd-rti", "rapportd RTIInputSystemService", "0x41", "")
	note := "hard_wall:software-only RemoteTextInput endpoint synthesis; flag=not_applicable(logic-injection); failed=software-substitute-to-distinct-consumer-Gate0-artifact; alternate=Simulator/CoreDevice/lockdown-Handoff-replay/pure-XPC-replay/local-endpoint-shaping; root_cause=live paired Universal Control/iPhone-Mirroring session must mint per-session endpoint and M2 lacks producer plus no paired device/session"
	if WallEscalation("rapportd-rti", note) {
		t.Fatalf("hardware/state-only wall must stay open and parked")
	}
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Status != StatusOpen {
		t.Fatalf("hardware/state-only wall closed lead: %+v", open)
	}
	if open[0].AttemptsSinceProgress != 1 {
		t.Fatalf("hardware/state-only wall should bump no-progress once, got %+v", open[0])
	}
	if !strings.Contains(open[0].NextMutation, "hardware/state blocker") {
		t.Fatalf("next mutation should preserve parked hardware blocker, got %q", open[0].NextMutation)
	}
}

func TestWallEscalationStillClosesSemanticSCSICopyinWall(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("iokit-scsitaskuserclient-doublefetch", "SCSITaskUserClient", "0x41", "")
	note := "hard_wall:SCSITaskUserClient ExecuteTask externalMethod double-fetch; flag=commpage-kernel; failed=cannot mutate index between FETCH1 and FETCH2; alternate=OOL structureInput shaping and Cynthion-FaceDancer provider census; root_cause=double-fetched SCSITaskData is immutable in-band MIG copyin not user-writable, physical Cynthion route is a separate device-served UASP lead"
	if !WallEscalation("iokit-scsitaskuserclient-doublefetch", note) {
		t.Fatalf("immutable-copyin SCSITask wall should remain terminal")
	}
	if got := ListEscalations("open"); len(got) != 0 {
		t.Fatalf("semantic SCSITask wall must close, still open: %+v", got)
	}
}

func TestReopenEscalationKeepsHistory(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-reopen", "fuzz:exr", "0x41", "")
	bumpAttempt("lead-reopen")
	real := "hard_wall:OOB read; flag=commpage-user; failed=no store reached; " +
		"alternate=tried groom + 2ch; root_cause=leaf never stores attacker byte"
	if !WallEscalation("lead-reopen", real) {
		t.Fatalf("real wall should close lead")
	}
	if ReopenEscalation("missing", "operator found missed route") {
		t.Fatalf("missing lead must not reopen")
	}
	if !ReopenEscalation("lead-reopen", "operator found missed route") {
		t.Fatalf("walled lead should reopen")
	}
	open := ListEscalations("open")
	if len(open) != 1 {
		t.Fatalf("want one reopened lead, got %d", len(open))
	}
	e := open[0]
	if e.Status != StatusOpen || e.WallReason != "" {
		t.Fatalf("reopened lead should be open without wall reason: %+v", e)
	}
	if e.Attempts != 1 || e.AttemptsSinceProgress != 1 {
		t.Fatalf("reopen must preserve attempt history, got attempts=%d since=%d", e.Attempts, e.AttemptsSinceProgress)
	}
	if !strings.Contains(e.NextMutation, "missed route") {
		t.Fatalf("reopen reason should become next mutation: %+v", e)
	}
	if got, ok := NextEscalation("w", 60); !ok || got.LeadKey != "lead-reopen" {
		t.Fatalf("reopened lead must be leaseable: ok=%v got=%+v", ok, got)
	}
	if ReopenEscalation("lead-reopen", "already open") {
		t.Fatalf("already-open lead must not report reopened")
	}
}

func TestNextEscalationPriority(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("artifact-lead", "s1", "0x1", "")
	OpenEscalation("control-lead", "s2", "0x2", "")
	AdvanceEscalation("control-lead", "") // -> control, outranks artifact
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "control-lead" {
		t.Fatalf("closest-to-flag first: got %+v ok=%v", got, ok)
	}
}

func TestNextEscalationStuckSinks(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("stuck", "s1", "0x1", "")
	OpenEscalation("fresh", "s2", "0x2", "")
	bumpAttempt("stuck") // same stage, but more no-progress attempts
	bumpAttempt("stuck")
	got, _ := NextEscalation("w1", 60)
	if got.LeadKey != "fresh" {
		t.Fatalf("stuck lead must sink below fresh: got %s", got.LeadKey)
	}
}

func TestNextEscalationSkipsRecentPreTargetAdmissionBlocker(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("research-intel-task-port-entitlement-overgrant-process-memory", "AMFI task port conversion", "", "primitive ready")
	OpenPrimitiveEscalation("high-reward-recovery:build-or-mediator-admission", "high-reward-recovery", "", "pre-target inventory")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["high-reward-recovery:build-or-mediator-admission"]
		e.NextMutation = "PRE_TARGET_NO_ADMISSION_DELTA: current_build=25F84 prior_build=25F84 build_delta=0 named_new_mediator_count=0 target_triggered=0; retry only after build delta or named Apple mediator+reachable consumer route"
		e.PreTargetBlocked = true
		e.PreTargetBlockedSet = true
		e.LastAttemptUnix = time.Now().Unix()
		m[e.LeadKey] = e
		writeEscalations(m)
	})
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "research-intel-task-port-entitlement-overgrant-process-memory" {
		t.Fatalf("recent pre-target admission blocker should not preempt runnable primitive: got %+v ok=%v", got, ok)
	}
}

func TestNextEscalationRequiresTypedClearAfterPreTargetAdmissionBlocker(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("high-reward-recovery:owned-peer-session-admission", "AWDL/AirDrop/Bluetooth/Continuity admission", "", "pre-target inventory")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["high-reward-recovery:owned-peer-session-admission"]
		e.NextMutation = "PRE_TARGET failure_class=transient-infra failure_subtype=session-absent; named_owned_peer_session_count=0; BASELINE_COMPLETE=1; target_triggered=0; cleanup complete"
		e.PreTargetBlocked = true
		e.PreTargetBlockedSet = true
		e.LastAttemptUnix = time.Now().Unix() - 3600
		m[e.LeadKey] = e
		writeEscalations(m)
	})
	if got, ok := NextEscalation("w0", 60); ok {
		t.Fatalf("an untyped park inside its bounded window must not recheck pre-target admission blocker: %+v", got)
	}
	SetEscalationPreTargetBlocked("high-reward-recovery:owned-peer-session-admission", false)
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "high-reward-recovery:owned-peer-session-admission" {
		t.Fatalf("typed pre-target clear should recheck admission blocker: got %+v ok=%v", got, ok)
	}
}

func TestNextEscalationRequiresTypedResourceDeltaAfterPreTargetAbsence(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("blocked-session", "Bluetooth", "", "primitive ready")
	OpenPrimitiveEscalation("runnable-neighbor", "Bluetooth", "", "primitive ready")

	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "blocked-session",
		FailureClass: "transient-infra", FailureSubtype: "session-absent",
		NextAction: "retry-later",
	})
	withEscalationLock(func() {
		m := readEscalations()
		e := m["blocked-session"]
		e.LastAttemptUnix = time.Now().Unix() - preTargetPrerequisiteRecheckSec - 1
		m[e.LeadKey] = e
		writeEscalations(m)
	})

	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "runnable-neighbor" {
		t.Fatalf("unchanged external session blocker must remain parked past timer: got %+v ok=%v", got, ok)
	}
	ReleaseLead("runnable-neighbor")
	if !LeaseLead("runnable-neighbor", "occupied", 3600) {
		t.Fatal("failed to occupy runnable neighbor for recovery assertion")
	}

	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "session-recovery",
		FailureSubtype: "session-absent", ResourceDelta: true,
	})
	got, ok = NextEscalation("w2", 60)
	if !ok || got.LeadKey != "blocked-session" {
		t.Fatalf("typed fleet resource delta must release matching blocker: got %+v ok=%v", got, ok)
	}
}

func TestObservePreTargetBlockedParksExistingEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	blocked := "high-reward-recovery:blocked-bounty-no-change"
	OpenPrimitiveEscalation(blocked, "BlastDoor", "work/leads/blocked/evidence/prior.txt", "primitive ready")
	OpenPrimitiveEscalation("runnable-neighbor", "ImageIO", "", "primitive ready")

	reward := Observe(AttemptResult{
		Lead:                blocked,
		Surface:             "BlastDoor",
		Strategy:            "reachable-parser-hot-target",
		Outcome:             "hold",
		Evidence:            "work/leads/blocked/evidence/no-change.txt",
		Note:                "TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0 GATE0_ARTIFACT=NONE",
		Build:               "26A5421a",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	if reward != 0 {
		t.Fatalf("pre-target blocked observe must stay audit-only, got reward %v", reward)
	}
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "runnable-neighbor" {
		t.Fatalf("pre-target blocked observe must park the high-reward lead and leave neighbor runnable: got %+v ok=%v", got, ok)
	}

	ReleaseLead("runnable-neighbor")
	if !LeaseLead("runnable-neighbor", "occupied", 3600) {
		t.Fatal("failed to occupy runnable neighbor")
	}
	if got, ok := NextEscalation("w2", 60); ok {
		t.Fatalf("pre-target blocked observe left the exact lead leaseable: %+v", got)
	}

	SetEscalationPreTargetBlocked(blocked, false)
	got, ok = NextEscalation("w3", 60)
	if !ok || got.LeadKey != blocked {
		t.Fatalf("explicit typed clear must restore the parked lead: got %+v ok=%v", got, ok)
	}

	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("yield:alias-pretarget", "BlastDoor", "", "primitive ready")
	Observe(AttemptResult{
		Lead:                "alias-pretarget",
		Surface:             "BlastDoor",
		Strategy:            "reachable-parser-hot-target",
		Outcome:             "hold",
		Evidence:            "work/leads/alias-pretarget/evidence/no-change.txt",
		Note:                "TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0 GATE0_ARTIFACT=NONE",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	alias := readEscalations()["yield:alias-pretarget"]
	if !alias.PreTargetBlockedSet || !alias.PreTargetBlocked {
		t.Fatalf("pre-target observe must park yield alias escalation too: %+v", alias)
	}
}

func TestFeedbackResourceDeltaDoesNotReleaseDifferentBlockerClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("blocked-device", "USB", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "blocked-device",
		FailureClass: "transient-infra", FailureSubtype: "device-absent",
		NextAction: "retry-later",
	})
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "session-recovery",
		FailureSubtype: "session-absent", ResourceDelta: true,
	})
	if got, ok := NextEscalation("w1", 60); ok {
		t.Fatalf("session recovery must not release device blocker: %+v", got)
	}
}

func TestExplicitPreTargetClearRemovesExactResourceSubtype(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("blocked-session", "Bluetooth", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "blocked-session",
		FailureClass: "transient-infra", FailureSubtype: "session-absent",
		NextAction: "retry-later",
	})
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("resource-blocked lead must start parked")
	}

	SetEscalationPreTargetBlocked("blocked-session", false)
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "blocked-session" {
		t.Fatalf("explicit pre-target clear must remove exact resource subtype: got %+v ok=%v", got, ok)
	}
}

func TestEscalationSummaryHidesResourceBlockedLeadUntilTypedDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("blocked-tart", "IOSurfaceRootUserClient", "", "primitive ready")
	OpenPrimitiveEscalation("runnable-neighbor", "CoreMedia", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "blocked-tart",
		FailureClass: "transient-infra", FailureSubtype: "tart-vm",
		NextAction: "retry-later",
	})

	summary := EscalationSummary()
	if strings.Contains(summary, "blocked-tart") {
		t.Fatalf("resource-blocked lead must not be advertised as resume-now work: %s", summary)
	}
	if !strings.Contains(summary, "runnable-neighbor") {
		t.Fatalf("runnable neighboring escalation must remain in prompt recall: %s", summary)
	}

	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "tart-recovery",
		FailureSubtype: "tart-vm", ResourceDelta: true,
	})
	if summary = EscalationSummary(); !strings.Contains(summary, "blocked-tart") {
		t.Fatalf("typed Tart resource delta must restore prompt admission: %s", summary)
	}
}

func TestReconcileEscalationsProjectsExistingResourceBlockerFeedback(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot("data/learning") })

	const lead = "yield:legacy-device-blocker"
	OpenPrimitiveEscalation(lead, "WebKit", "", "primitive ready")
	opened := ListEscalations("open")[0].OpenedUnix
	row, err := json.Marshal(FeedbackRecord{
		Unix: opened + 1, Kind: "observation", Lead: lead,
		FailureClass: "transient-infra", FailureSubtype: "device-absent",
		NextAction: "retry-later",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feedback.jsonl"), append(row, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	if n := ReconcileEscalationsWithFindings(); n != 0 {
		t.Fatalf("resource-state projection must not wall the lead, reconciled=%d", n)
	}
	if got, ok := NextEscalation("checker", 60); ok {
		t.Fatalf("legacy typed resource blocker stayed runnable: %+v", got)
	}
	blocked := ListEscalations("open")[0]
	if !blocked.PreTargetBlockedSet || !blocked.PreTargetBlocked || blocked.ResourceBlockerSubtype != "device-absent" {
		t.Fatalf("legacy typed blocker was not projected: %+v", blocked)
	}
}

func TestReconcileEscalationsIgnoresResourceFeedbackOlderThanLead(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot("data/learning") })

	const lead = "yield:newer-than-device-outage"
	OpenPrimitiveEscalation(lead, "WebKit", "", "primitive ready")
	opened := ListEscalations("open")[0].OpenedUnix
	row, err := json.Marshal(FeedbackRecord{
		Unix: opened - 1, Kind: "observation", Lead: lead,
		FailureClass: "transient-infra", FailureSubtype: "device-absent",
		NextAction: "retry-later",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feedback.jsonl"), append(row, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	ReconcileEscalationsWithFindings()
	got, ok := NextEscalation("checker", 60)
	if !ok || got.LeadKey != lead {
		t.Fatalf("pre-open resource event retroactively parked lead: %+v ok=%v", got, ok)
	}
}

func TestReconcileEscalationsReplaysLaterResourceDelta(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot("data/learning") })

	const lead = "yield:recovered-device-blocker"
	OpenPrimitiveEscalation(lead, "WebKit", "", "primitive ready")
	opened := ListEscalations("open")[0].OpenedUnix
	rows := []FeedbackRecord{
		{
			Unix: opened + 1, Kind: "observation", Lead: lead,
			FailureClass: "transient-infra", FailureSubtype: "device-absent",
			NextAction: "retry-later",
		},
		{
			Unix: opened + 2, Kind: "observation", Lead: lead,
			FailureSubtype: "device-absent", ResourceDelta: true,
		},
	}
	var payload []byte
	for _, record := range rows {
		row, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		payload = append(payload, row...)
		payload = append(payload, '\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "feedback.jsonl"), payload, 0o644); err != nil {
		t.Fatal(err)
	}

	ReconcileEscalationsWithFindings()
	got, ok := NextEscalation("checker", 60)
	if !ok || got.LeadKey != lead {
		t.Fatalf("newer resource delta did not restore lead: %+v ok=%v", got, ok)
	}
	if !got.PreTargetBlockedSet || got.PreTargetBlocked || got.ResourceBlockerSubtype != "" {
		t.Fatalf("replayed resource delta left stale blocker state: %+v", got)
	}
}

func TestNextEscalationDistinctWorkers(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-1", "s1", "0x1", "")
	OpenEscalation("lead-2", "s2", "0x2", "")
	a, _ := NextEscalation("w1", 60)
	b, _ := NextEscalation("w2", 60)
	if a.LeadKey == b.LeadKey {
		t.Fatalf("two workers must get distinct leads, both got %s", a.LeadKey)
	}
	if _, ok := NextEscalation("w3", 60); ok {
		t.Fatalf("no third lead left to hand out")
	}
}

func TestNextEscalationDedupesSubmissionAliases(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("yield:submissions/pkg-a", "package-blocker", "", "old duplicate")
	OpenPrimitiveEscalation("submissions/pkg-a", "package-blocker", "", "canonical package")
	for i := 0; i < 20; i++ {
		bumpAttempt("yield:submissions/pkg-a")
	}
	got, ok := NextEscalation("w1", 60)
	if !ok {
		t.Fatalf("expected canonical package escalation")
	}
	if got.LeadKey != "submissions/pkg-a" {
		t.Fatalf("got %q, want canonical submissions/pkg-a", got.LeadKey)
	}
	if _, ok := NextEscalation("w2", 60); ok {
		t.Fatalf("duplicate yield: alias must not lease separately")
	}
}

func TestSentPackageEscalationCanonicalLeadRequiresTypedImpactTierChange(t *testing.T) {
	repo := t.TempDir()
	SetDataRoot(filepath.Join(repo, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })

	const sentLead = "1784899442-sent-package"
	const upgradeLead = "1784899443-impact-upgrade"
	const openLead = "ordinary-open-lead"
	for _, lead := range []string{sentLead, upgradeLead} {
		dir := filepath.Join(repo, "submissions", lead)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), []byte(`{"status":"sent"}`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	OpenPrimitiveEscalation(sentLead, "sent surface", "", "stale resume")
	OpenPrimitiveEscalation(upgradeLead, "upgrade surface", "", "new impact tier")
	OpenPrimitiveEscalation(openLead, "open surface", "", "continue")
	if !SetEscalationImpactTierChange(upgradeLead, true) {
		t.Fatal("typed impact-tier upgrade flag should update an existing escalation")
	}

	summary := EscalationSummary()
	if strings.Contains(summary, sentLead) {
		t.Fatalf("sent package without typed impact upgrade must be quiet: %s", summary)
	}
	if !strings.Contains(summary, upgradeLead) || !strings.Contains(summary, openLead) {
		t.Fatalf("valid impact upgrade and ordinary open lead must remain visible: %s", summary)
	}

	first, ok := NextEscalation("w1", 60)
	if !ok || first.LeadKey == sentLead {
		t.Fatalf("sent package must not be leased, got %+v ok=%v", first, ok)
	}
	second, ok := NextEscalation("w2", 60)
	if !ok || second.LeadKey == sentLead || second.LeadKey == first.LeadKey {
		t.Fatalf("neighboring eligible lead must still lease, got %+v ok=%v", second, ok)
	}
	if _, ok := NextEscalation("w3", 60); ok {
		t.Fatal("only the sent package remains and must stay unleased")
	}
}

func TestEscalationSummary(t *testing.T) {
	SetDataRoot(t.TempDir())
	if EscalationSummary() != "" {
		t.Fatalf("empty queue must yield empty summary")
	}
	OpenEscalation("open-lead", "fuzz:exr", "0xdead", "/tmp/x.ips")
	s := EscalationSummary()
	if !strings.Contains(s, "open-lead") || !strings.Contains(s, "artifact") {
		t.Fatalf("summary must name the open lead + stage: %q", s)
	}
}

func TestSentPackageEscalationRequiresTypedImpactTierChange(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })

	lead := "1784899442-rapportd-xpc-entitlement-bypass-identity-poisoning"
	pkg := filepath.Join(root, "submissions", lead)
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "PACKAGE_STATUS.json"), []byte(`{"status":"sent"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	OpenPrimitiveEscalation(lead, "rapportd / Rapport.framework", "/tmp/proof.txt", "keep climbing")

	if _, ok := NextEscalation("w", 60); ok {
		t.Fatal("sent package must not be leased without a typed impact-tier change")
	}
	if got := EscalationSummary(); strings.Contains(got, lead) {
		t.Fatalf("sent package must not appear in open recall: %q", got)
	}

	if !SetEscalationImpactTierChange(lead, true) {
		t.Fatal("typed impact-tier change should update an existing escalation")
	}
	got, ok := NextEscalation("w", 60)
	if !ok || got.LeadKey != lead || !got.ImpactTierChange {
		t.Fatalf("typed impact-tier change must restore eligibility: ok=%v got=%+v", ok, got)
	}
	if summary := EscalationSummary(); !strings.Contains(summary, lead) {
		t.Fatalf("typed impact-tier change must restore recall visibility: %q", summary)
	}
}

func TestSentPackageEscalationMatchesSubmissionAlias(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })

	name := "1785000000-alias-package"
	pkg := filepath.Join(root, "submissions", name)
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusForTest(t, pkg, "sent")
	OpenPrimitiveEscalation("submissions/"+name, "service", "/tmp/proof.txt", "keep climbing")

	if _, ok := NextEscalation("w", 60); ok {
		t.Fatal("sent submissions/ alias must not be leased")
	}
}

func TestSuppressedFindingPackageEscalationByLeadSlugStaysUnleased(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "apple-cve-cve-2025-43341-macos-26-storage"
	const evidence = "work/leads/apple-cve-cve-2025-43341-macos-26-storage/evidence/cycle-23-storagekitd-boundary-replay-26A5388g.txt"
	writePackageStatusForTest(t, filepath.Join(root, "submissions", "1786785130-variant-map-storagekitd-diskForPath-root-existence"), "suppressed")
	writeJSONLine(t, FindingsFile(), Finding{
		Unix:     1786785130,
		Lead:     lead,
		Surface:  "variant-map",
		Strategy: "storagekitd:diskForPath-root-existence-oracle",
		Kind:     "leak",
		Evidence: evidence,
		Sig:      "leak|lead:" + lead,
	})
	OpenEscalation(lead, "variant-map", "", evidence)
	OpenPrimitiveEscalation("yield:"+lead, "Storage", "", "stale alias")

	if _, ok := NextEscalation("w", 60); ok {
		t.Fatal("suppressed package tied to the confirmed finding must not be leased by lead slug")
	}
	if got := EscalationSummary(); strings.Contains(got, lead) {
		t.Fatalf("suppressed package must not appear in open recall: %q", got)
	}
}

func TestClosedLeadDossierStaysOutOfEscalationRecallAndLease(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "quicklook-thumbnails-imageio-jp2-j2k"
	OpenPrimitiveEscalation(lead, "QuickLook thumbnails / ImageIO JP2", "", "stale mutation")
	if err := CloseLeadWorkspace(lead, "hard_wall: primitive=none; target=JP2; failed_step=control replay; alternate_shaping=exact current-build replay; root_cause=semantic false positive"); err != nil {
		t.Fatal(err)
	}

	if _, ok := NextEscalation("w", 60); ok {
		t.Fatal("closed exact dossier must not be leased")
	}
	if got := EscalationSummary(); strings.Contains(got, lead) {
		t.Fatalf("closed exact dossier must not appear in open recall: %q", got)
	}
	for _, row := range ListEscalations("open") {
		if row.LeadKey == lead {
			t.Fatalf("closed exact dossier must not appear in open escalation list: %+v", row)
		}
	}
}

func TestTerminalLeadDossierRetiresMatchingPrimitiveArmOnly(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const deadArm = "about-extension-aedesc-deputy"
	const sibling = "mobilerepaird-libfdr-sibling"
	OpenPrimitiveEscalation(deadArm, "CoreRepairUI / AboutExtension deputy", "", "stale AboutExtension entrypoint")
	OpenPrimitiveEscalation(sibling, "CoreRepairUI / mobilerepaird", "", "unattempted sibling consumer")
	SetEscalationIdentity(deadArm, AttemptResult{Lead: deadArm, Strategy: "confused-deputy"})
	SetEscalationIdentity(sibling, AttemptResult{Lead: sibling, Strategy: "libfdr-consumer"})

	info, err := LeadWorkspaceForKey(deadArm)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := LeadWorkspaceManifest{
		Version:     leadWorkspaceManifestVersion,
		LeadKey:     deadArm,
		Status:      "open",
		Surface:     "CoreRepairUI",
		Strategy:    "confused-deputy",
		Method:      "static-audit",
		Location:    "AboutSettings:handleOpenParameterWithAeDesc:",
		UpdatedUnix: time.Now().Unix() + 1,
		LastOutcome: "rejected",
		LastNote:    "Stale open-escalation superseded by current disasm; exact leaf/entrypoint pair is closed; sibling consumers remain unattempted.",
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	got, ok := NextEscalation("w", 60)
	if !ok || got.LeadKey != sibling {
		t.Fatalf("terminal dossier must retire only the matching arm, ok=%v got=%+v", ok, got)
	}
	if summary := EscalationSummary(); strings.Contains(summary, deadArm) || !strings.Contains(summary, sibling) {
		t.Fatalf("recall must hide closed exact arm while preserving sibling, summary=%q", summary)
	}
	all := map[string]Escalation{}
	for _, row := range ListEscalations("") {
		all[row.LeadKey] = row
	}
	if all[deadArm].Status != StatusOpen {
		t.Fatalf("terminal dossier filter must not mutate the append-only row: %+v", all[deadArm])
	}
}

func TestNoChangePivotLeadDossierRetiresMatchingPrimitiveArm(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "security-qlgenerator-current-build-delta"
	OpenPrimitiveEscalation(lead, "QuickLook Security.qlgenerator", "", "stale delta gate")
	SetEscalationIdentity(lead, AttemptResult{Lead: lead, Strategy: "current-build-delta-gate"})
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := LeadWorkspaceManifest{
		Version:     leadWorkspaceManifestVersion,
		LeadKey:     lead,
		Status:      "open",
		Surface:     "QuickLook Security.qlgenerator",
		Strategy:    "current-build-delta-gate",
		Method:      "runtime-trace",
		Location:    "Security.qlgenerator:_ParsedUnicodeStrings",
		UpdatedUnix: time.Now().Unix() + 1,
		LastOutcome: "hold",
		LastNote:    "NO_CHANGE: target build and source unchanged; no new deterministic sink; pivot to another open escalation",
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, ok := NextEscalation("w", 60); ok {
		t.Fatal("current no-change/pivot arm must not be leased")
	}
	if summary := EscalationSummary(); strings.Contains(summary, lead) {
		t.Fatalf("no-change/pivot arm must not appear in recall: %q", summary)
	}
}

func TestOpenOrMissingLeadDossierRemainsEscalationEligible(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "fresh-primitive-without-dossier"
	OpenPrimitiveEscalation(lead, "ImageIO", "", "continue conversion")
	got, ok := NextEscalation("w", 60)
	if !ok || got.LeadKey != lead {
		t.Fatalf("missing dossier must remain eligible: ok=%v got=%+v", ok, got)
	}
}

func TestNextEscalationRefreshesStaleSnapshotFromLeadDossier(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "apple-cve-current-runtime-blocker"
	OpenPrimitiveEscalation(lead, "Kernel", "work/leads/missing-old.md", "producer absent")
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	currentEvidence := filepath.Join(info.EvidenceDir, "current-runtime.txt")
	if err := os.WriteFile(currentEvidence, []byte("TARGET_TRIGGER_SENT=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := LeadWorkspaceManifest{
		Version:      leadWorkspaceManifestVersion,
		LeadKey:      lead,
		Status:       "open",
		UpdatedUnix:  time.Now().Unix() + 1,
		LastEvidence: "work/verify-vm-evidence/rotated-away.txt",
		LastNote:     "blocked at SIP-on destination task-port admission; next=broker obtains destination task port",
		Evidence: []LeadWorkspaceEvidence{{
			Unix: time.Now().Unix(), Path: currentEvidence,
		}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	got, ok := NextEscalation("w", 60)
	if !ok {
		t.Fatal("current open dossier must remain eligible")
	}
	if got.Evidence != currentEvidence {
		t.Fatalf("evidence=%q, want latest existing dossier copy %q", got.Evidence, currentEvidence)
	}
	if got.NextMutation != manifest.LastNote {
		t.Fatalf("next_mutation=%q, want current dossier note %q", got.NextMutation, manifest.LastNote)
	}
}

func TestNextEscalationKeepsNewerQueueSnapshotThanLeadDossier(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "fresh-queue-snapshot"
	currentEvidence := filepath.Join(root, "current-queue.txt")
	if err := os.WriteFile(currentEvidence, []byte("current\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	OpenPrimitiveEscalation(lead, "Kernel", currentEvidence, "current queue mutation")
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := LeadWorkspaceManifest{
		Version:      leadWorkspaceManifestVersion,
		LeadKey:      lead,
		Status:       "open",
		UpdatedUnix:  1,
		LastEvidence: "work/leads/old/evidence.txt",
		LastNote:     "obsolete dossier mutation",
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	got, ok := NextEscalation("w", 60)
	if !ok {
		t.Fatal("fresh queue snapshot must remain eligible")
	}
	if got.Evidence != currentEvidence || got.NextMutation != "current queue mutation" {
		t.Fatalf("newer queue snapshot was overwritten: %+v", got)
	}
}

func TestNextEscalationRefreshesMissingEvidenceFromOlderDossier(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "apple-cve-newer-blocker-missing-evidence"
	const newerMutation = "PRE_TARGET invalid-command: task-port handoff rejected; next=derive a legitimate broker"
	OpenPrimitiveEscalation(lead, "Kernel", "work/leads/missing-old.md", newerMutation)
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	currentEvidence := filepath.Join(info.EvidenceDir, "current-runtime.txt")
	if err := os.WriteFile(currentEvidence, []byte("TARGET_TRIGGER_SENT=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := LeadWorkspaceManifest{
		Version:     leadWorkspaceManifestVersion,
		LeadKey:     lead,
		Status:      "open",
		UpdatedUnix: 1,
		LastNote:    "obsolete producer absent",
		Evidence: []LeadWorkspaceEvidence{{
			Unix: 1, Path: currentEvidence,
		}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	withEscalationLock(func() {
		m := readEscalations()
		e := m[lead]
		e.LastAttemptUnix = 2
		m[lead] = e
		writeEscalations(m)
	})

	got, ok := NextEscalation("w", 60)
	if !ok {
		t.Fatal("current open queue row must remain eligible")
	}
	if got.Evidence != currentEvidence {
		t.Fatalf("missing evidence was not refreshed: got %q want %q", got.Evidence, currentEvidence)
	}
	if got.NextMutation != newerMutation {
		t.Fatalf("newer queue mutation was overwritten: got %q want %q", got.NextMutation, newerMutation)
	}
}

func TestCapabilityOpportunityStaysOutOfEscalationRecallAndIsRetired(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	recursive := "capability-opportunity:artifact-to-impact-upgrade:capabilityopportunityartifact-to-impact-upgrade"
	single := "capability-opportunity:artifact-to-impact-upgrade:calaccessd-property-read"
	appleLead := "apple-cve-cve-2026-99999-macos-kernel"
	OpenPrimitiveEscalation(recursive, "Calendar", "", "stale recursive routing identity")
	OpenPrimitiveEscalation(single, "APPLEWORM feedback ledger", "", "self-improvement work belongs in the capability queue")
	OpenPrimitiveEscalation(appleLead, "Kernel", "", "valid Apple conversion")

	got, ok := NextEscalation("w", 60)
	if !ok || got.LeadKey != appleLead {
		t.Fatalf("capability rows must stay out of Gate-0 escalation leases while Apple rows remain eligible: ok=%v got=%+v", ok, got)
	}
	if summary := EscalationSummary(); strings.Contains(summary, recursive) || strings.Contains(summary, single) || !strings.Contains(summary, appleLead) {
		t.Fatalf("unexpected capability escalation recall admission: %q", summary)
	}
	if n := ReconcileEscalationsWithFindings(); n != 2 {
		t.Fatalf("reconcile must retire both legacy capability rows, got %d", n)
	}
	rows := readEscalations()
	for _, key := range []string{recursive, single} {
		if e := rows[key]; e.Status != StatusWalled || !strings.Contains(e.WallReason, "self-improvement") {
			t.Fatalf("capability row %q was not retired with typed reason: %+v", key, e)
		}
	}
	if e := rows[appleLead]; e.Status != StatusOpen {
		t.Fatalf("neighboring Apple escalation must remain open: %+v", e)
	}
}

func TestNextEscalationMatchingSkipsCallerOwnedRowAndLeasesNeighbor(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	overseer := "apple-cve-cve-2024-40788-macos-12-7-6-kernel"
	hunter := "apple-cve-cve-2026-99999-macos-kernel"
	OpenPrimitiveEscalation(overseer, "APPLEWORM retrospective control plane", "", "overseer repair")
	OpenPrimitiveEscalation(hunter, "Kernel", "", "valid Apple conversion")

	got, ok := NextEscalationMatching("w", 60, func(e Escalation) bool {
		return e.LeadKey != overseer
	})
	if !ok || got.LeadKey != hunter {
		t.Fatalf("caller-owned row must be skipped while neighboring hunter row remains leaseable: ok=%v got=%+v", ok, got)
	}
	if LeaseLead(overseer, "checker", 60) != true {
		t.Fatal("skipped caller-owned row must not have been leased")
	}
}

func TestObserveOpensOnNovelCrash(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Lead: "exr-dimprod", Surface: "fuzz:exr", Strategy: "dimprod",
		Outcome: "crashed", Novel: true, FAR: "0xdead", Evidence: writeCrashIPS(t)})
	if len(ListEscalations("open")) != 1 {
		t.Fatalf("novel crash must open an escalation")
	}
}

func TestObserveNoArtifactDoesNotOpen(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Lead: "x", Surface: "fuzz:exr", Strategy: "y",
		Outcome: "crashed", Novel: true, FAR: "0x0"}) // FAR=0 -> gated out, not an artifact
	if len(ListEscalations("open")) != 0 {
		t.Fatalf("FAR=0 NULL-deref must NOT open an escalation")
	}
}

func TestObserveConvertedAdvances(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Lead: "lead-x", Surface: "s", Strategy: "a", Outcome: "crashed", Novel: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Lead: "lead-x", Surface: "s", Strategy: "b", Outcome: "crashed", Converted: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	if ListEscalations("open")[0].Stage != StageControl {
		t.Fatalf("converted must advance the stage")
	}
}

func TestObserveFlaggedBanksAndKeepsClimbing(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Lead: "lead-f", Surface: "s", Strategy: "a", Outcome: "crashed", Novel: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Lead: "lead-f", Surface: "s", Strategy: "target-flag:commpage-user",
		Outcome: "flagged", Novel: true, Evidence: writeFlagIPS(t), Note: "FLAG_CAPTURED=commpage-user:x6==target"})
	if len(ConfirmedFindings()) == 0 {
		t.Fatalf("flag capture must bank a confirmed finding")
	}
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StageFlag {
		t.Fatalf("max-impact: lead stays open at flag to pursue PC/RCE, got %+v", open)
	}
}

func TestObserveWeakWallStaysOpen(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Lead: "lead-w", Surface: "s", Strategy: "a", Outcome: "crashed", Novel: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Lead: "lead-w", Surface: "s", Strategy: "target-flag:commpage-user",
		Outcome: "crashed", FAR: "0x4141", Note: "FLAG_NOT_CAPTURED=hard_wall: ran once, probably patched"})
	if len(ListEscalations("open")) != 1 {
		t.Fatalf("weak wall must keep the lead open")
	}
}

func TestStaleCooldownBackoff(t *testing.T) {
	base := staleReattemptCooldownSec
	capSec := staleReattemptCooldownCapSec
	// At/below the stuck threshold: base interval (the caller only consults this once stuck, but the
	// function must still be well-defined and never dip below base).
	if got := staleCooldownSec(staleAttemptThreshold); got != base {
		t.Fatalf("at threshold: got %d want base %d", got, base)
	}
	// Freshly stuck (one attempt past the threshold): still the base interval.
	if got := staleCooldownSec(staleAttemptThreshold + 1); got != base {
		t.Fatalf("freshly stuck: got %d want base %d", got, base)
	}
	// One doubling step past the threshold: 2x base.
	if got := staleCooldownSec(2*staleAttemptThreshold + 1); got != base*2 {
		t.Fatalf("one step: got %d want %d", got, base*2)
	}
	// Chronic lead (rapportd-class, ASP 458 all no-progress) backs off to the cap — never above it.
	if got := staleCooldownSec(458); got != capSec {
		t.Fatalf("chronic: got %d want cap %d", got, capSec)
	}
	// Monotonic non-decreasing across the range, always within [base, cap]. A backoff that dipped would
	// let a chronic lead re-burn selection slots; one that exceeded the cap would become a permanent wall.
	prev := int64(0)
	for asp := 0; asp <= 600; asp++ {
		cd := staleCooldownSec(asp)
		if cd < base || cd > capSec {
			t.Fatalf("asp=%d cd=%d out of [%d,%d]", asp, cd, base, capSec)
		}
		if cd < prev {
			t.Fatalf("asp=%d cd=%d decreased from %d", asp, cd, prev)
		}
		prev = cd
	}
}

func TestNextEscalationPrioritizesForcedUnblocker(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("ordinary-fresh", "variant-diff", "", "ordinary fresh primitive")
	OpenPrimitiveEscalation("operator-forced", "variant-diff", "", "FORCED_UNBLOCKER: run whole-fileset semantic differ")
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "operator-forced" {
		t.Fatalf("forced unblocker should outrank ordinary primitive, got ok=%v row=%+v", ok, got)
	}
}

func TestNextEscalationPrioritizesHighRewardRecovery(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("high-reward-recovery:blocked-bounty", "high-reward-recovery", "", "VP9/Lghrn frame-size overflow candidate")
	OpenEscalation("fuzz-jsc-stale", "JavaScriptCore / Safari", "0x0", "")
	withEscalationLock(func() {
		m := readEscalations()
		// Give the high-reward lead more no-progress attempts than the fresh low-reward lead.
		e := m["high-reward-recovery:blocked-bounty"]
		e.AttemptsSinceProgress = 3
		m[e.LeadKey] = e
		writeEscalations(m)
	})
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "high-reward-recovery:blocked-bounty" {
		t.Fatalf("high-reward recovery must outrank fresh low-reward lead: got %+v ok=%v", got, ok)
	}
}

// evidenceFile writes a real non-empty artifact: leakEvidenceOK/crashIPSProves stat the path, so a
// synthetic string silently fails HasArtifact and would make these tests pass vacuously.
func evidenceFile(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("captured victim output\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// tccEvidenceFile writes evidence in the shape flagCaptureEvidenceOK accepts for a TCC flag. Any
// NON-TCC flag must be backed by a persisted .ips, so TCC is the shape a routing test can express
// without fabricating a crash report.
func tccEvidenceFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "TARGET_FLAG_RESULT_tcc.txt")
	if err := os.WriteFile(p, []byte("kTCCServiceCamera\nUser: modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSameUIDVictimOpensPrimitiveNotArtifact pins the Gate-0 boundary clause for NON-crash
// artifacts. SelfHarness is set only by IPS parsing, so an oslog-backed leak had no boundary check
// at all. Asserts the row EXISTS at the primitive rung -- checking only "not artifact" would pass
// vacuously if the lead were dropped entirely.
func TestSameUIDVictimOpensPrimitiveNotArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	key := "octane-same-uid"
	routeEscalation(AttemptResult{
		Surface: key, Lead: key, Outcome: "leaked", Novel: true,
		Evidence:             evidenceFile(t, "victim_oslog.txt"),
		BoundaryUIDsReported: true, AttackerUID: 501, VictimUID: 501,
		Note: "distinct pid ASOctaneSupportXPCService, same uid",
	})
	rows := readEscalations()
	if len(rows) == 0 {
		t.Fatal("same-uid lead must still be tracked, not discarded")
	}
	for _, e := range rows {
		if e.Stage == StageArtifact || e.Stage == StageFlag {
			t.Fatalf("same-uid victim must not reach a ready artifact rung: %+v", e)
		}
		if e.Stage != StagePrimitive {
			t.Fatalf("expected the conversion rung, got %+v", e)
		}
	}
}

// TestSameUIDSandboxedVictimStillOpensArtifact is the key correction: uid equality is not a
// boundary failure when the attacker is sandboxed. A sandboxed app driving an unsandboxed
// per-user service at the same uid crosses the App Sandbox boundary. Live 2026-07-31:
// App-Sandbox -> ASOctaneSupportXPCService confused deputy.
func TestSameUIDSandboxedVictimStillOpensArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	key := "octane-sandboxed-same-uid"
	routeEscalation(AttemptResult{
		Surface: key, Lead: key, Outcome: "leaked", Novel: true,
		Evidence:             evidenceFile(t, "victim_oslog.txt"),
		BoundaryUIDsReported: true, AttackerUID: 501, VictimUID: 501,
		AttackerSandboxed: true,
		SandboxImpact:     "victim-sensitive-data",
		Note:              "distinct pid ASOctaneSupportXPCService, same uid, but attacker sandboxed",
	})
	rows := readEscalations()
	if len(rows) == 0 {
		t.Fatal("sandboxed same-uid leak must still be tracked")
	}
	for _, e := range rows {
		if e.Stage == StagePrimitive {
			t.Fatalf("sandboxed same-uid victim must NOT be demoted to conversion rung: %+v", e)
		}
		if e.Stage != StageArtifact {
			t.Fatalf("sandboxed same-uid victim must open the artifact rung, got %+v", e)
		}
	}
}

func TestSameUIDSandboxedAttackerFixtureStaysPrimitive(t *testing.T) {
	SetDataRoot(t.TempDir())
	evidence := evidenceFile(t, "victim_oslog.txt")
	Observe(AttemptResult{
		Surface: "octane-sandboxed-attacker-fixture", Lead: "octane-sandboxed-attacker-fixture",
		Outcome: "leaked", Novel: true, Evidence: evidence,
		Primitive:            "unsandboxed service reads caller-selected denied path",
		BoundaryUIDsReported: true, AttackerUID: 501, VictimUID: 501,
		AttackerSandboxed: true,
		SandboxImpact:     "attacker-controlled-fixture",
		Note:              "service returned synthetic StoreKit product data staged by the attacker",
	})
	rows := readEscalations()
	if len(rows) == 0 {
		t.Fatal("boundary-only sandbox primitive must remain queued for impact conversion")
	}
	for _, row := range rows {
		if row.Stage != StagePrimitive {
			t.Fatalf("attacker-controlled sandbox fixture must stay primitive, got %+v", row)
		}
	}
	if len(ConfirmedFindings()) != 0 {
		t.Fatal("attacker-controlled sandbox fixture must not bank a confirmed finding")
	}
}

// TestCrossUIDVictimStillOpensArtifact is the negative half: a real uid crossing must advance.
func TestCrossUIDVictimStillOpensArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	key := "real-boundary"
	routeEscalation(AttemptResult{
		Surface: key, Lead: key, Outcome: "leaked", Novel: true,
		Evidence:             evidenceFile(t, "root_daemon.log"),
		BoundaryUIDsReported: true, AttackerUID: 501, VictimUID: 0,
		Note: "root daemon consumed attacker bytes",
	})
	rows := readEscalations()
	if len(rows) == 0 {
		t.Fatal("a genuine uid crossing must still open an escalation")
	}
	for _, e := range rows {
		if e.Stage == StagePrimitive {
			t.Fatalf("cross-uid leak must not be demoted to the conversion rung: %+v", e)
		}
	}
}

// TestUnreportedUIDsFailOpen is the safety property that makes this change deployable: the existing
// corpus never set uids, and uid 0 is root, so a 0-valued sentinel would have demoted everything.
func TestUnreportedUIDsFailOpen(t *testing.T) {
	if SameUIDNoBoundary(AttemptResult{}) {
		t.Fatal("zero-value AttemptResult must read as unknown, not as attacker 0 == victim 0")
	}
	if SameUIDNoBoundary(AttemptResult{AttackerUID: 0, VictimUID: 0}) {
		t.Fatal("uids without BoundaryUIDsReported must fail open")
	}
	if !SameUIDNoBoundary(AttemptResult{BoundaryUIDsReported: true, AttackerUID: 0, VictimUID: 0}) {
		t.Fatal("root attacking root IS same-uid once reported")
	}
}

// TestLeadKeyCaseNormalizedSoRowsDoNotFork pins the duplicate-lane bug: consumers already lowercase
// lead keys, but leadKey returned the raw string, so one lead spawned independently-leased rows.
func TestLeadKeyCaseNormalizedSoRowsDoNotFork(t *testing.T) {
	upper := leadKey(AttemptResult{Lead: "fsl_ios_23F84_0585caa2f96e_firmware-static-lead"})
	lower := leadKey(AttemptResult{Lead: "fsl_ios_23f84_0585caa2f96e_firmware-static-lead"})
	if upper != lower {
		t.Fatalf("case variants must resolve to one key: %q vs %q", upper, lower)
	}
	// Underscores must survive: slugging them to dashes would rewrite every existing key.
	if !strings.Contains(upper, "_") {
		t.Fatalf("lead key must not be slugged, got %q", upper)
	}
}

func TestDeferStaleBacklogRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()

	// fresh zero-attempt row stays open
	OpenEscalation("fresh-zero", "fuzz:exr", "0x1", "/tmp/fresh.ips")
	// stale zero-attempt row gets deferred
	OpenEscalation("stale-zero", "fuzz:exr", "0x2", "/tmp/stale.ips")
	// a row with attempts is not touched
	OpenEscalation("stale-attempted", "fuzz:exr", "0x3", "/tmp/attempted.ips")
	// submitted-prefixed row is skipped
	OpenEscalation("submissions/old-zero", "fuzz:exr", "0x4", "/tmp/old.ips")

	withEscalationLock(func() {
		m := readEscalations()
		for key, e := range m {
			switch key {
			case "stale-zero", "stale-attempted", "submissions/old-zero":
				e.OpenedUnix = now.Add(-72 * time.Hour).Unix()
			}
			if key == "stale-attempted" {
				e.Attempts = 1
			}
			m[key] = e
		}
		writeEscalations(m)
	})

	if got := DeferStaleBacklogRows(48 * time.Hour); got != 1 {
		t.Fatalf("expected 1 deferred, got %d", got)
	}

	open := ListEscalations("open")
	if len(open) != 3 {
		t.Fatalf("expected 3 open rows, got %d", len(open))
	}
	walled := ListEscalations("walled")
	if len(walled) != 1 || walled[0].LeadKey != "stale-zero" || walled[0].WallReason != autoBacklogDeferReason {
		t.Fatalf("expected stale-zero deferred, got %+v", walled)
	}
}

// --- queue admission contract regressions (RC1 alias split, RC2 hold counter) ---

const testRealHardWall = "hard_wall:OOB read; flag=commpage-user; failed=no store reached; " +
	"alternate=tried groom + 2ch; root_cause=load faults before any store executes"

// RC2 exact-failure repro: a lead whose failure mode is "HOLD every cycle" used to sit at
// AttemptsSinceProgress=0 forever, so staleAttemptThreshold never fired and the stale sink in
// effRank never applied (28 live rows, 519 absorbed hold cycles, worst holds=55 asp=0).
func TestOpenPrimitiveEscalationRepeatHoldBumpsStuckCounter(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("held-lead", "fuzz:exr", "/tmp/h.log", "needs distinct victim")
	if got := ListEscalations("open")[0].AttemptsSinceProgress; got != 0 {
		t.Fatalf("first open must start at 0, got %d", got)
	}
	for i := 0; i < staleAttemptThreshold+1; i++ {
		OpenPrimitiveEscalation("held-lead", "fuzz:exr", "/tmp/h.log", "still needs distinct victim")
	}
	e := ListEscalations("open")[0]
	if e.AttemptsSinceProgress != staleAttemptThreshold+1 {
		t.Fatalf("repeat holds must bump the no-progress counter: got %d want %d",
			e.AttemptsSinceProgress, staleAttemptThreshold+1)
	}
	if e.AttemptsSinceProgress <= staleAttemptThreshold {
		t.Fatalf("counter must cross staleAttemptThreshold so the stale sink can apply")
	}
	if e.NextMutation != "still needs distinct victim" {
		t.Fatalf("conversion hint refresh must survive the fix, got %q", e.NextMutation)
	}
}

// RC2 opposite edge: real progress must still zero the counter, so bumping on hold cannot
// starve a lead that is actually converting.
func TestOpenPrimitiveEscalationProgressStillResetsCounter(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("converting-lead", "fuzz:exr", "/tmp/c.log", "hold note")
	for i := 0; i < 5; i++ {
		OpenPrimitiveEscalation("converting-lead", "fuzz:exr", "/tmp/c.log", "hold note")
	}
	if ListEscalations("open")[0].AttemptsSinceProgress != 5 {
		t.Fatalf("setup: want 5 no-progress attempts")
	}
	// A Gate-0 artifact graduates primitive -> artifact and must reset progress.
	OpenEscalation("converting-lead", "fuzz:exr", "0xfeed", "/tmp/c.ips")
	e := ListEscalations("open")[0]
	if e.Stage != StageArtifact {
		t.Fatalf("artifact must graduate the stage, got %v", e.Stage)
	}
	if e.AttemptsSinceProgress != 0 {
		t.Fatalf("progress must reset the counter, got %d", e.AttemptsSinceProgress)
	}
	// And AdvanceEscalation likewise.
	OpenPrimitiveEscalation("converting-lead", "fuzz:exr", "/tmp/c.log", "hold again")
	AdvanceEscalation("converting-lead", "/tmp/c2.ips")
	if got := ListEscalations("open")[0].AttemptsSinceProgress; got != 0 {
		t.Fatalf("AdvanceEscalation must reset the counter, got %d", got)
	}
}

// RC1 exact-failure repro: walling "X" left "yield:X" open; NextEscalation filters Status!=open
// BEFORE alias grouping, so the walled twin is dropped and the open twin becomes the sole alias
// candidate -- the wall actively selected the survivor (31/31 live split identities).
func TestWallEscalationFansOutToAliasTwins(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("twin-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("yield:twin-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("unrelated-lead", "fuzz:exr", "0x41", "")
	if !WallEscalation("twin-lead", testRealHardWall) {
		t.Fatalf("real wall must return true")
	}
	open := map[string]bool{}
	for _, e := range ListEscalations("open") {
		open[e.LeadKey] = true
	}
	if open["twin-lead"] || open["yield:twin-lead"] {
		t.Fatalf("both alias identities must be walled, open=%v", open)
	}
	// Opposite edge: an unrelated lead must NOT be swept up by the fan-out.
	if !open["unrelated-lead"] {
		t.Fatalf("fan-out must not close unrelated leads, open=%v", open)
	}
}

// RC1 opposite edge: a WEAK wall must not fan out. It stays a no-progress bump on the exact key.
func TestWeakWallDoesNotFanOutToAliasTwins(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("weak-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("yield:weak-lead", "fuzz:exr", "0x41", "")
	if WallEscalation("weak-lead", "hard_wall: ran out of time") {
		t.Fatalf("weak wall must return false")
	}
	if len(ListEscalations("open")) != 2 {
		t.Fatalf("weak wall must leave both alias identities OPEN")
	}
}

// RC1 secondary: a single TrimPrefix normalised "yield:yield:X" to "yield:X", a THIRD identity
// for the same lead that escaped alias grouping entirely.
func TestEscalationAliasKeyIsIdempotent(t *testing.T) {
	base := escalationAliasKey("lead-x")
	if base == "" {
		t.Fatalf("bare key must produce an alias")
	}
	for _, k := range []string{"yield:lead-x", "yield:yield:lead-x", "yield:yield:yield:lead-x"} {
		if got := escalationAliasKey(k); got != base {
			t.Fatalf("alias must be stable at every prefix depth: %q -> %q want %q", k, got, base)
		}
	}
	// Same contract for path-shaped submission keys, whose package-name branch used to run
	// BEFORE the prefix strip.
	pbase := escalationAliasKey("submissions/pkg-a")
	for _, k := range []string{"yield:submissions/pkg-a", "yield:yield:submissions/pkg-a"} {
		if got := escalationAliasKey(k); got != pbase {
			t.Fatalf("submission alias depth-unstable: %q -> %q want %q", k, got, pbase)
		}
	}
	// Opposite edge: genuinely different leads must NOT collapse into one alias.
	if escalationAliasKey("lead-x") == escalationAliasKey("lead-y") {
		t.Fatalf("distinct leads must not share an alias")
	}
}

// The one-shot reconciler repairs rows already split by the pre-fan-out writers, and is idempotent.
func TestReconcileEscalationAliasesClosesOpenTwinsIdempotently(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("split-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("yield:split-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("clean-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("yield:clean-lead", "fuzz:exr", "0x41", "")
	// Simulate a pre-fix split: wall ONE identity directly in the store.
	withEscalationLock(func() {
		m := readEscalations()
		e := m["split-lead"]
		e.Status = StatusWalled
		e.WallReason = testRealHardWall
		m["split-lead"] = e
		writeEscalations(m)
	})
	n, closed := ReconcileEscalationAliases()
	if n != 1 || len(closed) != 1 || closed[0] != "yield:split-lead" {
		t.Fatalf("reconciler must close exactly the open twin, n=%d closed=%v", n, closed)
	}
	if ListEscalations("walled")[0].WallReason == "" {
		t.Fatalf("donor wall reason must propagate")
	}
	// Opposite edge: a group with NO terminal member is left fully open.
	open := map[string]bool{}
	for _, e := range ListEscalations("open") {
		open[e.LeadKey] = true
	}
	if !open["clean-lead"] || !open["yield:clean-lead"] {
		t.Fatalf("groups without a terminal verdict must stay open, open=%v", open)
	}
	// Idempotent: a second run finds nothing.
	if n2, _ := ReconcileEscalationAliases(); n2 != 0 {
		t.Fatalf("second run must be a no-op, got %d", n2)
	}
}

// GATE 0c regression: the first cut of the reconciler treated the loop's own housekeeping
// sentinels as verdicts and fanned them across the alias group, silently retiring leads the
// surviving twin was keeping alive (it swept the rank-5 high-reward
// research-intel-pac-bypass-controlled-call-escalation row on the live ledger).
func TestReconcileEscalationAliasesIgnoresAdministrativeParks(t *testing.T) {
	SetDataRoot(t.TempDir())
	for _, reason := range []string{autoBacklogDeferReason, autoQuarantineReason} {
		SetDataRoot(t.TempDir())
		OpenEscalation("parked-lead", "fuzz:exr", "0x41", "")
		OpenEscalation("yield:parked-lead", "fuzz:exr", "0x41", "")
		withEscalationLock(func() {
			m := readEscalations()
			e := m["parked-lead"]
			e.Status = StatusWalled
			e.WallReason = reason
			m["parked-lead"] = e
			writeEscalations(m)
		})
		n, closed := ReconcileEscalationAliases()
		if n != 0 || len(closed) != 0 {
			t.Fatalf("%q must not fan out: n=%d closed=%v", reason, n, closed)
		}
		open := ListEscalations("open")
		if len(open) != 2 {
			t.Fatalf("administrative parks must normalize to open without closing the live twin: %+v", open)
		}
	}
	// Opposite edge: a REAL hard wall in the same shape still fans out.
	SetDataRoot(t.TempDir())
	OpenEscalation("real-walled-lead", "fuzz:exr", "0x41", "")
	OpenEscalation("yield:real-walled-lead", "fuzz:exr", "0x41", "")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["real-walled-lead"]
		e.Status = StatusWalled
		e.WallReason = testRealHardWall
		m["real-walled-lead"] = e
		writeEscalations(m)
	})
	if n, _ := ReconcileEscalationAliases(); n != 1 {
		t.Fatalf("a real hard wall must still fan out, got n=%d", n)
	}
}

func TestReconcileEscalationAliasesClosesQuarantinedPrimitiveTwin(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "apple-cve-cve-2025-43341-macos-26-storage"
	writeJSONLine(t, FindingsFile(), Finding{
		Unix:     1,
		Lead:     "unrelated-finding",
		Surface:  "unrelated",
		Strategy: "runtime",
		Kind:     "leak",
		Evidence: "work/leads/unrelated/evidence.txt",
		Sig:      "leak|lead:unrelated-finding",
	})
	OpenEscalation(lead, "variant-map", "0x41", "work/leads/stale-artifact.txt")
	OpenPrimitiveEscalation("yield:"+lead, "Storage", "", "stale alias still open")
	withEscalationLock(func() {
		m := readEscalations()
		e := m[lead]
		e.Status = StatusWalled
		e.WallReason = autoQuarantineReason
		m[lead] = e
		writeEscalations(m)
	})

	n, closed := ReconcileEscalationAliases()
	if n != 1 || len(closed) != 1 || closed[0] != "yield:"+lead {
		t.Fatalf("quarantined artifact row must close its primitive alias twin, n=%d closed=%v", n, closed)
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("") {
		rows[row.LeadKey] = row
	}
	if rows["yield:"+lead].Status != StatusWalled || rows["yield:"+lead].WallReason != autoQuarantineReason {
		t.Fatalf("primitive alias twin did not inherit quarantine: %+v", rows["yield:"+lead])
	}
	if n, closed := ReconcileEscalationAliases(); n != 0 || len(closed) != 0 {
		t.Fatalf("quarantined primitive alias twin must stay closed on the second run, n=%d closed=%v", n, closed)
	}
	if row := readEscalations()["yield:"+lead]; row.Status != StatusWalled || row.WallReason != autoQuarantineReason {
		t.Fatalf("second run reopened the primitive alias twin: %+v", row)
	}
}

func TestReconcileEscalationAliasesTerminalizesExactKilledFalsePositive(t *testing.T) {
	SetDataRoot(t.TempDir())
	const (
		deadLead = "ipsw-cross-version-diff:macos:ipswxd-0b4a196db35c419a"
		liveLead = "ipsw-cross-version-diff:macos:ipswxd-livebeef"
		strategy = "changed-leaf-attribution"
	)
	OpenPrimitiveEscalation(deadLead, "NetAuth", "", "semantic changed-leaf row needs review")
	OpenPrimitiveEscalation(liveLead, "NetAuth", "", "different arm with the same surface stays open")
	SetEscalationIdentity(deadLead, AttemptResult{
		Lead:     deadLead,
		Surface:  "NetAuth",
		Strategy: strategy,
		Build:    "26A5421a",
	})
	SetEscalationIdentity(liveLead, AttemptResult{
		Lead:     liveLead,
		Surface:  "NetAuth",
		Strategy: strategy,
		Build:    "26A5421a",
	})
	if err := RecordFalsePositive(AttemptResult{
		Lead:     deadLead,
		Surface:  "NetAuth",
		Strategy: strategy,
		Build:    "26A5421a",
	}, "_NAShouldConnectDisplayWithOptions changed-leaf row", "all callers preserve checks; no trusted field", 6); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}

	n, closed := ReconcileEscalationAliases()
	if n != 1 || len(closed) != 1 || closed[0] != deadLead {
		t.Fatalf("killed-fp exact arm must be terminalized, n=%d closed=%v", n, closed)
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("") {
		rows[row.LeadKey] = row
	}
	if rows[deadLead].Status != StatusWalled || !strings.Contains(rows[deadLead].WallReason, "killed-fp") {
		t.Fatalf("dead lead not terminalized as killed-fp: %+v", rows[deadLead])
	}
	if rows[liveLead].Status != StatusOpen {
		t.Fatalf("sibling arm must remain open: %+v", rows[liveLead])
	}
	if n2, closed2 := ReconcileEscalationAliases(); n2 != 0 || len(closed2) != 0 {
		t.Fatalf("second reconcile must be idempotent, n=%d closed=%v", n2, closed2)
	}
}

func TestReconcileEscalationAliasesTerminalizesKilledFalsePositiveProvenanceCorrection(t *testing.T) {
	SetDataRoot(t.TempDir())
	const (
		deadLead = "ipsw-cross-version-diff:macos:ipswxd-bec74307766dec58"
		liveLead = "ipsw-cross-version-diff:macos:ipswxd-live-method"
	)
	OpenPrimitiveEscalation(deadLead, "StorageKit", "work/leads/dead/evidence/static-audit.md", "PROVENANCE_CORRECTION artifact_sha256=81bcd")
	OpenPrimitiveEscalation(liveLead, "StorageKit", "work/leads/live/evidence/runtime.txt", "different method stays open")
	SetEscalationIdentity(deadLead, AttemptResult{
		Lead:     deadLead,
		Surface:  "StorageKit",
		Strategy: "provenance-correction",
		Build:    "26A5416b",
	})
	SetEscalationIdentity(liveLead, AttemptResult{
		Lead:     liveLead,
		Surface:  "StorageKit",
		Strategy: "auth-state-machine",
		Build:    "26A5416b",
	})
	if err := RecordFalsePositive(AttemptResult{
		Lead:     deadLead,
		Surface:  "StorageKit",
		Strategy: "variant-diff",
		Build:    "26A5416b",
	}, "changed-leaf-attribution paired -[SKPartition name] with resizePartitionID:size:offset:error:", "exact getter is only ldr x0,[x0,#8]; ret; no trusted field or unsafe sink", 8); err != nil {
		t.Fatalf("RecordFalsePositive(dead): %v", err)
	}
	if err := RecordFalsePositive(AttemptResult{
		Lead:     liveLead,
		Surface:  "StorageKit",
		Strategy: "variant-diff",
		Build:    "26A5416b",
	}, "same lead under a different non-maintenance method", "variant-only artifact disproved, alternate method not covered", 8); err != nil {
		t.Fatalf("RecordFalsePositive(live): %v", err)
	}

	n, closed := ReconcileEscalationAliases()
	if n != 1 || len(closed) != 1 || closed[0] != deadLead {
		t.Fatalf("provenance-correction exact KILLED-FP must terminalize, n=%d closed=%v", n, closed)
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("") {
		rows[row.LeadKey] = row
	}
	if rows[deadLead].Status != StatusWalled || rows[deadLead].WallReason != killedFalsePositiveTerminalReason {
		t.Fatalf("dead provenance-correction lead not terminalized: %+v", rows[deadLead])
	}
	if rows[liveLead].Status != StatusOpen {
		t.Fatalf("non-maintenance strategy mismatch must remain open: %+v", rows[liveLead])
	}
}

func TestPreTargetPrerequisiteStateIsTypedAndLegacyRowsMigrate(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("typed-blocked", "high-reward-recovery", "", "ordinary retry note")
	SetEscalationPreTargetBlocked("typed-blocked", true)
	typed := readEscalations()["typed-blocked"]
	if !typed.PreTargetBlocked || !preTargetPrerequisiteBlocked(typed) {
		t.Fatalf("explicit typed blocker must drive cooldown: %+v", typed)
	}

	OpenPrimitiveEscalation("typed-ready", "high-reward-recovery", "", "TARGET_TRIGGER_SENT=0 failure_subtype=producer-absent")
	SetEscalationPreTargetBlocked("typed-ready", false)
	ready := readEscalations()["typed-ready"]
	if ready.PreTargetBlocked || preTargetPrerequisiteBlocked(ready) {
		t.Fatalf("explicit false must not be overridden by prose: %+v", ready)
	}

	OpenPrimitiveEscalation("legacy-blocked", "high-reward-recovery", "", "TARGET_TRIGGER_SENT=0 failure_subtype=producer-absent")
	n, migrated := ReconcileEscalationAliases()
	if n != 0 {
		t.Fatalf("pre-target migration must not count as alias closure, got %d", n)
	}
	if len(migrated) != 0 {
		t.Fatalf("pre-target migration must not report alias closures: %v", migrated)
	}
	legacy := readEscalations()["legacy-blocked"]
	if !legacy.PreTargetBlocked || !legacy.PreTargetBlockedSet {
		t.Fatalf("legacy blocker must migrate to typed state: %+v", legacy)
	}
}

func TestReconcileEscalationAliasesBackfillsLegacyHoldCounters(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("legacy-holds", "codec", "", "retry")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["legacy-holds"]
		e.LastProgressUnix = 100
		e.AttemptsSinceProgress = 1
		m["legacy-holds"] = e
		writeEscalations(m)
	})
	rows := "{\"unix\":101,\"outcome\":\"hold\",\"lead\":\"legacy-holds\"}\n" +
		"{\"unix\":102,\"outcome\":\"hold\",\"lead\":\"legacy-holds\"}\n" +
		"{\"unix\":103,\"outcome\":\"parsed\",\"lead\":\"legacy-holds\"}\n"
	if err := os.WriteFile(outcomeFile(), []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	ReconcileEscalationAliases()
	e := readEscalations()["legacy-holds"]
	if e.AttemptsSinceProgress != 2 {
		t.Fatalf("legacy hold counter must match post-progress ledger holds, got %d", e.AttemptsSinceProgress)
	}
}

// TestBrokenToolContractParksEscalationUntilRepair pins the harness-contract
// admission gate.
//
// Measured failure (2026-08-23, live ledger): the depth-first queue re-leased
// `quicklook-security-qlgenerator-oob-read-conversion` 21 times while every
// paired observation came back `failure_class=invalid-command
// next_action=modify` — the command never reached the Apple target, so the
// cycle produced no evidence at all. Across the last 2000 observations, 118
// rows were invalid-command/modify and 63 of them were repeats of a lead that
// had already reported the same broken contract.
//
// ApplyFeedbackEscalationResourceState only parks TYPED RESOURCE subtypes
// (tart-vm / session-absent / device-absent / ...). An invalid-command row
// carries no failure_subtype at all, so nothing parked it and the scheduler
// re-served the identical broken command every cycle. The repair lane already
// exists — yieldNextFromInvalidCommandRepairs mints
// `capability-opportunity:harness-invalid-command-repair:<compact key>` at
// priority 210-235 and its reject_if literally reads "same vulnerable surface
// or lane is retried while the latest structured feedback for this key remains
// failure_class=invalid-command" — but that contract was prose only.
func TestBrokenToolContractParksEscalationUntilRepair(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("quicklook-security-qlgenerator-oob-read-conversion", "QuickLook Security.qlgenerator", "", "primitive ready")
	OpenPrimitiveEscalation("runnable-neighbor", "CoreMedia", "", "primitive ready")

	// Exact failure repro: the broken-contract lead must stop being leased.
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "quicklook-security-qlgenerator-oob-read-conversion",
		Outcome: "hold", FailureClass: "invalid-command", NextAction: "modify",
	})
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "runnable-neighbor" {
		t.Fatalf("broken tool contract must park its own lead and leave neighbors runnable: got %+v ok=%v", got, ok)
	}
	if summary := EscalationSummary(); strings.Contains(summary, "quicklook-security-qlgenerator-oob-read-conversion") {
		t.Fatalf("broken-contract lead must not be advertised as resume-now work: %s", summary)
	}
	ReleaseLead("runnable-neighbor")
	if !LeaseLead("runnable-neighbor", "occupied", 3600) {
		t.Fatal("failed to occupy runnable neighbor")
	}
	if _, ok := NextEscalation("w2", 60); ok {
		t.Fatal("broken-contract lead was leased while its harness contract was still broken")
	}

	// Unlock path: an observation on the REPAIR lane for the same compact key
	// releases the vulnerable lane. Gate and unlock share one key derivation, so
	// they can never disagree.
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 101, Kind: "observation",
		Lead:         "capability-opportunity:harness-invalid-command-repair:quicklooksecurityqlgeneratoroobreadconversion",
		Outcome:      "runnable",
		FailureClass: "none", NextAction: "extend",
	})
	got, ok = NextEscalation("w3", 60)
	if !ok || got.LeadKey != "quicklook-security-qlgenerator-oob-read-conversion" {
		t.Fatalf("repaired tool contract must restore admission: got %+v ok=%v", got, ok)
	}
}

// TestToolContractGateOppositeEdges proves the gate does not over-park: only the
// state that actually mints a repair row parks a lead, an unrelated lead is
// never parked, and a terminal invalid-command decision retires instead of
// parking.
func TestToolContractGateOppositeEdges(t *testing.T) {
	// Opposite edge 1: invalid-command with a NON-modify next action mints no
	// repair row, so parking it would starve the lead with no unlock lane.
	for _, next := range []string{"pivot", "retry-later", "extend", ""} {
		SetDataRoot(t.TempDir())
		OpenPrimitiveEscalation("lead-a", "Surface A", "", "primitive ready")
		ApplyFeedbackEscalationToolContractState(FeedbackRecord{
			Unix: 100, Kind: "observation", Lead: "lead-a", Outcome: "hold",
			FailureClass: "invalid-command", NextAction: next,
		})
		if _, ok := NextEscalation("w1", 60); !ok {
			t.Fatalf("next_action=%q mints no repair row and must not park the lead", next)
		}
	}

	// Opposite edge 2: a typed target-result blocker is NOT a broken tool
	// contract and must keep flowing through the resource gate unchanged.
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("lead-b", "Surface B", "", "primitive ready")
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "lead-b", Outcome: "hold",
		FailureClass: "transient-infra", FailureSubtype: "tart-vm", NextAction: "retry-later",
	})
	if _, ok := NextEscalation("w1", 60); !ok {
		t.Fatal("transient-infra blocker must not be parked by the tool-contract gate")
	}

	// Opposite edge 3: an unrelated lead is never parked by another lead's broken
	// contract.
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("broken-lead", "Surface broken", "", "primitive ready")
	OpenPrimitiveEscalation("other-lead", "Surface other", "", "primitive ready")
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "broken-lead", Outcome: "hold",
		FailureClass: "invalid-command", NextAction: "modify",
	})
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "other-lead" {
		t.Fatalf("unrelated lead must stay runnable: got %+v ok=%v", got, ok)
	}

	// Opposite edge 4: a PRE-TARGET-BLOCKED self-report is not repair evidence.
	// The lead's own failing cycle also writes a `hold` row; counting it as
	// recovery is how a lead silences its own repair signal (the outcome-side
	// rule invalidCommandRepairRecoveredOutcome exists for exactly this).
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("selfsilence", "Surface self", "", "primitive ready")
	OpenPrimitiveEscalation("neighbor", "Surface neighbor", "", "primitive ready")
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "selfsilence", Outcome: "hold",
		FailureClass: "invalid-command", NextAction: "modify",
	})
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "selfsilence", Outcome: "hold",
		FailureClass: "transient-infra", NextAction: "retry-later",
		PreTargetBlocked: true, PreTargetBlockedSet: true,
	})
	ReleaseLead("neighbor")
	if !LeaseLead("neighbor", "occupied", 3600) {
		t.Fatal("failed to occupy neighbor")
	}
	if got, ok := NextEscalation("w1", 60); ok {
		t.Fatalf("pre-target-blocked self-report must not count as tool-contract repair: %+v", got)
	}

	// Opposite edge 5: a terminal invalid-command decision retires the key
	// instead of parking it forever.
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("terminal-lead", "Surface terminal", "", "primitive ready")
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "terminal-lead", Outcome: "hold",
		FailureClass: "invalid-command", NextAction: "modify",
	})
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "terminal-lead", Outcome: "hold",
		FailureClass: "invalid-command", NextAction: "suppress",
	})
	if _, ok := NextEscalation("w1", 60); !ok {
		t.Fatal("terminal invalid-command decision must release the park")
	}
}

// TestToolContractParkAndRepairRowNeverDiverge pins the alignment between the
// escalation park (feedback.jsonl) and the queued repair row (outcomes.jsonl).
// yieldNextFromInvalidCommandRepairs retires a repair group on a recovering
// OUTCOME row; if the escalation park ignored that channel, a lead could lose
// its visible unlock lane while staying parked — starvation with nothing queued
// to fix it.
func TestToolContractParkAndRepairRowNeverDiverge(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("outcome-repaired", "Surface repaired", "", "primitive ready")
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "outcome-repaired", Outcome: "hold",
		FailureClass: "invalid-command", NextAction: "modify",
	})
	if _, ok := NextEscalation("w1", 60); ok {
		t.Fatal("broken tool contract must park before the outcome-side release")
	}

	// Exact failure repro: an outcome row that got past the contract releases it.
	ReleaseEscalationToolContractOnOutcome(AttemptResult{
		Lead: "outcome-repaired", Outcome: "parsed", Evidence: "work/leads/outcome-repaired/evidence/smoke.txt",
	})
	got, ok := NextEscalation("w2", 60)
	if !ok || got.LeadKey != "outcome-repaired" {
		t.Fatalf("recovering outcome row must release the tool-contract park: got %+v ok=%v", got, ok)
	}

	// Opposite edge 1: an outcome with NO evidence and NO note is not recovery —
	// it matches the repair producer's own predicate, which requires one of them.
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("bare-outcome", "Surface outcome", "", "primitive ready")
	ApplyFeedbackEscalationToolContractState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "bare-outcome", Outcome: "hold",
		FailureClass: "invalid-command", NextAction: "modify",
	})
	ReleaseEscalationToolContractOnOutcome(AttemptResult{Lead: "bare-outcome", Outcome: "parsed"})
	if _, ok := NextEscalation("w1", 60); ok {
		t.Fatal("evidence-free outcome row wrongly released the tool-contract park")
	}

	// Opposite edge 2: a non-runnable outcome class never releases.
	ReleaseEscalationToolContractOnOutcome(AttemptResult{
		Lead: "bare-outcome", Outcome: "infra_error", Evidence: "e.txt",
	})
	if _, ok := NextEscalation("w2", 60); ok {
		t.Fatal("infra_error outcome wrongly released the tool-contract park")
	}
}

// TestProducerAbsentDeltaOnOneLeadDoesNotUnparkExactPairSiblings is the RED
// reproduction of the 2026-08-23 escalate-next thrash: a producer-absent
// resource_delta recorded on ONE lead (a stock ShareKit producer on the current
// build) cleared resource_blocker_subtype from EVERY producer-absent escalation
// row, re-admitting exact-build-pair leads whose Sequoia 24G inputs were still
// absent. The producer is a per-lead exact input, so its recovery is lead-scoped.
func TestProducerAbsentDeltaOnOneLeadDoesNotUnparkExactPairSiblings(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("apple-cve-exact-pair-sibling", "NetFSFramework", "", "primitive ready")
	OpenPrimitiveEscalation("blocker-unlock:method-rotation:sharekit", "AppSandbox", "", "primitive ready")

	for _, lead := range []string{"apple-cve-exact-pair-sibling", "blocker-unlock:method-rotation:sharekit"} {
		ApplyFeedbackEscalationResourceState(FeedbackRecord{
			Unix: 100, Kind: "observation", Lead: lead,
			FailureClass: "transient-infra", FailureSubtype: "producer-absent",
			NextAction: "retry-later",
		})
	}
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("both producer-absent leads must start parked")
	}

	// One lead proves ITS producer exists. Nothing about the sibling's exact
	// 24G517->24G624 pair changed.
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "blocker-unlock:method-rotation:sharekit",
		FailureSubtype: "producer-absent", ResourceDelta: true,
	})

	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "blocker-unlock:method-rotation:sharekit" {
		t.Fatalf("lead-scoped producer delta must release its own lead: got %+v ok=%v", got, ok)
	}
	if got, ok := NextEscalation("w2", 60); ok {
		t.Fatalf("producer-absent delta must not unpark an unrelated exact-pair sibling: %+v", got)
	}
}

// TestProducerAbsentSiblingReleasedByItsOwnDelta is the opposite edge: the
// lead-scoped valve must still work, or the gate becomes a one-way ratchet.
func TestProducerAbsentSiblingReleasedByItsOwnDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("apple-cve-exact-pair-sibling", "NetFSFramework", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "apple-cve-exact-pair-sibling",
		FailureClass: "transient-infra", FailureSubtype: "producer-absent",
		NextAction: "retry-later",
	})
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("producer-absent lead must start parked")
	}
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "apple-cve-exact-pair-sibling",
		FailureSubtype: "producer-absent", ResourceDelta: true,
	})
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "apple-cve-exact-pair-sibling" {
		t.Fatalf("same-lead producer delta must release the parked lead: got %+v ok=%v", got, ok)
	}
}

// TestRuntimeLabDeltaStillClearsFleetWide is the opposite edge for the runtime-lab
// class: a FIRST host-wide lab outage recovery must keep releasing every lead
// parked on it (both leads here are freshly parked, AttemptsSinceProgress <= 1).
// Narrowing this to lead scope would strand hundreds of siblings that never emit
// their own delta.
func TestRuntimeLabDeltaStillClearsFleetWide(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("blocked-tart-a", "IOSurface", "", "primitive ready")
	OpenPrimitiveEscalation("blocked-tart-b", "AppleAVD", "", "primitive ready")
	for _, lead := range []string{"blocked-tart-a", "blocked-tart-b"} {
		ApplyFeedbackEscalationResourceState(FeedbackRecord{
			Unix: 100, Kind: "observation", Lead: lead,
			FailureClass: "transient-infra", FailureSubtype: "tart-vm",
			NextAction: "retry-later",
		})
	}
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("both tart-vm leads must start parked")
	}
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "verify-vm:smoke",
		FailureSubtype: "tart-vm", ResourceDelta: true,
	})
	first, ok := NextEscalation("w1", 60)
	if !ok {
		t.Fatal("fleet tart delta must release the first parked lead")
	}
	second, ok := NextEscalation("w2", 60)
	if !ok {
		t.Fatalf("fleet tart delta must release EVERY parked lead, only %s came back", first.LeadKey)
	}
	if first.LeadKey == second.LeadKey {
		t.Fatalf("expected two distinct released leads, got %s twice", first.LeadKey)
	}
}

func TestHostPolicyDeltaClearsFleetWide(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("blocked-host-policy-a", "QuickLook", "", "primitive ready")
	OpenPrimitiveEscalation("blocked-host-policy-b", "Spotlight", "", "primitive ready")
	for _, lead := range []string{"blocked-host-policy-a", "blocked-host-policy-b"} {
		ApplyFeedbackEscalationResourceState(FeedbackRecord{
			Unix: 100, Kind: "observation", Lead: lead,
			FailureClass: "transient-infra", FailureSubtype: "host-policy",
			NextAction: "retry-later",
		})
	}
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("both host-policy leads must start parked")
	}
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 101, Kind: "observation", Lead: "host-policy-recovery",
		FailureSubtype: "host-policy", ResourceDelta: true,
	})
	first, ok := NextEscalation("w1", 60)
	if !ok {
		t.Fatal("fleet host-policy delta must release the first parked lead")
	}
	second, ok := NextEscalation("w2", 60)
	if !ok {
		t.Fatalf("fleet host-policy delta must release EVERY parked lead, only %s came back", first.LeadKey)
	}
	if first.LeadKey == second.LeadKey {
		t.Fatalf("expected two distinct released leads, got %s twice", first.LeadKey)
	}
}

// TestProducerAbsentParksYieldAliasTwin covers the alias hole the same pass
// exposed: escalations exist under both `X` and `yield:X`, and a typed blocker
// observed on one must park the twin, or the twin stays leasable and the thrash
// continues under the alias key.
func TestProducerAbsentParksYieldAliasTwin(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("apple-cve-twin", "CoreServices", "", "primitive ready")
	OpenPrimitiveEscalation("yield:apple-cve-twin", "CoreServices", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "apple-cve-twin",
		FailureClass: "transient-infra", FailureSubtype: "producer-absent",
		NextAction: "retry-later",
	})
	// NextEscalation collapses alias twins, but EscalationSummary lists every open
	// row: an unparked twin is advertised to the model as resume-now work and the
	// prompt-driven cycle repeats the blocked attempt outside the scheduler.
	summary := EscalationSummary()
	if strings.Contains(summary, "apple-cve-twin") {
		t.Fatalf("typed producer blocker must park both alias twins, recall still advertises: %s", summary)
	}
}

func TestPrerequisiteMissingParksYieldAliasTwin(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("admission-cve-twin", "high-reward-recovery", "", "primitive ready")
	OpenPrimitiveEscalation("yield:admission-cve-twin", "high-reward-recovery", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 100, Kind: "observation", Lead: "admission-cve-twin",
		FailureClass: "transient-infra", FailureSubtype: "prerequisite-missing",
		NextAction: "retry-later",
	})
	summary := EscalationSummary()
	if strings.Contains(summary, "admission-cve-twin") {
		t.Fatalf("typed prerequisite blocker must park both alias twins, recall still advertises: %s", summary)
	}
}

// TestReconcileEscalationAliasesKeepsOrphanQuarantineWalled locks the oscillation fix.
//
// Observed live on the M2 (26A5421a, 2026-08-29): the overseer's per-cycle `escalate-reconcile`
// walled 20 orphaned open rows with autoQuarantineReason, and the very next
// `escalate-reconcile aliases` re-opened all 20 unconditionally. Doctor's "stale escalation
// quarantine" gate therefore flapped PASS/WARN on identical ledger state (0 -> 20 -> 0 within
// minutes) and `self_audit.py --strict` flapped RED, while the orphaned rows kept re-entering the
// selection queue. Two repairers in one binary asserted the opposite verdict about the same row.
//
// autoQuarantineReason is a lifecycle verdict authored against the confirmed-finding ledger, so the
// alias normalizer may only undo it when the quarantine is provably FALSE — the same predicate
// wall_audit.go already uses. autoBacklogDeferReason stays unconditional: it is scheduler backoff
// with no peer repairer asserting the opposite (GATE 0c).
func TestReconcileEscalationAliasesKeepsOrphanQuarantineWalled(t *testing.T) {
	SetDataRoot(t.TempDir())
	ips := writeCrashIPS(t)
	Observe(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x12340000", Evidence: ips})
	if len(ConfirmedFindings()) == 0 {
		t.Fatal("setup: expected a confirmed finding so the finding index is non-empty")
	}

	// Orphan: no confirmed finding backs it by lead key, FAR, or evidence.
	OpenEscalation("orphan-lead", "fuzz:jp2", "0xdeadbeef", "")
	if n := ReconcileEscalationsWithFindings(); n != 1 {
		t.Fatalf("setup: reconcile must quarantine the orphan, walled=%d want 1", n)
	}
	if e := readEscalations()["orphan-lead"]; e.Status != StatusWalled || e.WallReason != autoQuarantineReason {
		t.Fatalf("setup: orphan must be auto-quarantined, got %+v", e)
	}

	if _, _ = ReconcileEscalationAliases(); true {
		e := readEscalations()["orphan-lead"]
		if e.Status != StatusWalled || e.WallReason != autoQuarantineReason {
			t.Fatalf("alias normalizer re-opened a genuinely orphaned quarantine (oscillates with ReconcileEscalationsWithFindings): %+v", e)
		}
	}
	if got := StaleOpenEscalationCount(); got != 0 {
		t.Fatalf("doctor gate must stay clean after alias reconcile, stale=%d want 0", got)
	}

	// Opposite edge 1: a FAR-backed row wrongly carrying the quarantine IS a false park and must
	// still normalize back to open — the repair path stays intact.
	OpenEscalation("mislabeled-backed-lead", "fuzz:exr", "0x12340000", ips)
	withEscalationLock(func() {
		m := readEscalations()
		e := m["mislabeled-backed-lead"]
		e.Status = StatusWalled
		e.WallReason = autoQuarantineReason
		m["mislabeled-backed-lead"] = e
		writeEscalations(m)
	})
	ReconcileEscalationAliases()
	if e := readEscalations()["mislabeled-backed-lead"]; e.Status != StatusOpen || e.WallReason != "" {
		t.Fatalf("a FALSE quarantine on a finding-backed row must normalize to open: %+v", e)
	}

	// Opposite edge 2: a StagePrimitive conversion lead is never orphaned (GATE 0c) — it must
	// normalize to open even with no backing finding.
	OpenPrimitiveEscalation("primitive-lead", "fuzz:jp2", "", "convert to distinct victim")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["primitive-lead"]
		e.Status = StatusWalled
		e.WallReason = autoQuarantineReason
		m["primitive-lead"] = e
		writeEscalations(m)
	})
	ReconcileEscalationAliases()
	if e := readEscalations()["primitive-lead"]; e.Status != StatusOpen {
		t.Fatalf("StagePrimitive conversion lead must never stay quarantined: %+v", e)
	}

	// Opposite edge 3: backlog defer is scheduler backoff and keeps normalizing unconditionally.
	OpenEscalation("backlog-lead", "fuzz:jp2", "0xfeedface", "")
	withEscalationLock(func() {
		m := readEscalations()
		e := m["backlog-lead"]
		e.Status = StatusWalled
		e.WallReason = autoBacklogDeferReason
		m["backlog-lead"] = e
		writeEscalations(m)
	})
	ReconcileEscalationAliases()
	if e := readEscalations()["backlog-lead"]; e.Status != StatusOpen || e.NextMutation != autoBacklogDeferReason {
		t.Fatalf("backlog defer must keep normalizing to open with the reason as hint: %+v", e)
	}
}

// parkTartLeadWithNoProgressAttempts drives a lead into the state the live queue
// actually reaches: parked on tart-vm after n no-progress attempts, exactly as
// ParkEscalationPreTargetAttempt records them.
func parkTartLeadWithNoProgressAttempts(lead string, n int) {
	for i := 0; i < n; i++ {
		ParkEscalationPreTargetAttempt(AttemptResult{
			Lead:                lead,
			PreTargetBlocked:    true,
			PreTargetBlockedSet: true,
			FailureSubtype:      "tart-vm",
		})
	}
}

// TestFleetTartDeltaCannotUnparkRepeatedlyNoProgressLead is the RED reproduction
// of the runtime-lab twin of the ShareKit static-input over-clear.
//
// Live measurement on the 26A5425a queue: 1135 open escalations, 356 immediately
// eligible, 138 of those still PRE_TARGET with TARGET_TRIGGER_SENT=0, and 76-80
// of THOSE were unparked by a tart-vm resource_delta recorded on an unrelated
// lead (only 5 by their own lead's delta). Those leads need absent historical
// cve-victim bases; the delta's oracle only smoke-tests the two CONFIGURED
// host-exact bases, so it cannot speak for them. Each unpark re-advertised the
// lead under "OPEN ESCALATIONS ... resume these depth-first", the hunter
// re-derived the same block, re-parked, and the next unrelated smoke run unparked
// it again -- permanent churn.
func TestFleetTartDeltaCannotUnparkRepeatedlyNoProgressLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("historical-base-lead", "IOSurface", "", "primitive ready")
	parkTartLeadWithNoProgressAttempts("historical-base-lead", 2)
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("lead must start parked on tart-vm")
	}
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 200, Kind: "observation", Lead: "verify-vm:macos-27.0-26a5425a-sipon",
		FailureSubtype: "tart-vm", ResourceDelta: true,
	})
	if got, ok := NextEscalation("w1", 60); ok {
		t.Fatalf("fleet tart-vm delta on an unrelated lead must NOT unpark a lead that already burned repeated no-progress attempts under the same subtype: got %s", got.LeadKey)
	}
}

// TestFleetTartDeltaStillClearsAfterASingleNoProgressAttempt is the opposite edge
// of the RED case above at the boundary: one genuine transient outage parks the
// lead once, and the recovery delta must still release it. Without this the fix
// would strand every lead on its first real lab outage.
func TestFleetTartDeltaStillClearsAfterASingleNoProgressAttempt(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("transient-outage-lead", "AppleAVD", "", "primitive ready")
	parkTartLeadWithNoProgressAttempts("transient-outage-lead", 1)
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("lead must start parked on tart-vm")
	}
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 200, Kind: "observation", Lead: "verify-vm:macos-27.0-26a5425a-sipon",
		FailureSubtype: "tart-vm", ResourceDelta: true,
	})
	if _, ok := NextEscalation("w1", 60); !ok {
		t.Fatal("a first transient lab outage must still be released fleet-wide")
	}
}

// TestOwnLeadTartDeltaReleasesRepeatedlyNoProgressLead is the release valve: the
// sticky park is not terminal. The lead that actually proves ITS instance exists
// (its own resource_delta) is admitted no matter how many no-progress attempts it
// burned, so the fix cannot become a permanent wall.
func TestOwnLeadTartDeltaReleasesRepeatedlyNoProgressLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("historical-base-lead", "IOSurface", "", "primitive ready")
	parkTartLeadWithNoProgressAttempts("historical-base-lead", 5)
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 200, Kind: "observation", Lead: "historical-base-lead",
		FailureSubtype: "tart-vm", ResourceDelta: true,
	})
	if _, ok := NextEscalation("w1", 60); !ok {
		t.Fatal("a resource_delta recorded for the lead itself must release it regardless of attempt count")
	}
}

// TestFleetTartDeltaDoesNotDisturbSiblingsItCannotSpeakFor proves the clear is
// per-lead selective, not all-or-nothing: in one delta the fresh sibling is
// released while the repeatedly-blocked sibling stays parked.
func TestFleetTartDeltaDoesNotDisturbSiblingsItCannotSpeakFor(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("fresh-sibling", "QuickLook", "", "primitive ready")
	OpenPrimitiveEscalation("stuck-sibling", "Spotlight", "", "primitive ready")
	parkTartLeadWithNoProgressAttempts("fresh-sibling", 1)
	parkTartLeadWithNoProgressAttempts("stuck-sibling", 4)
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 200, Kind: "observation", Lead: "verify-vm:macos-27.0-26a5425a-sipon",
		FailureSubtype: "tart-vm", ResourceDelta: true,
	})
	got, ok := NextEscalation("w1", 60)
	if !ok {
		t.Fatal("the freshly parked sibling must be released")
	}
	if got.LeadKey != "fresh-sibling" {
		t.Fatalf("wrong sibling released: got %s", got.LeadKey)
	}
	if extra, ok := NextEscalation("w2", 60); ok {
		t.Fatalf("the repeatedly-blocked sibling must stay parked, got %s", extra.LeadKey)
	}
}

// --- prose-vs-typed lead wall (2026-09-02 defect: `hard_wall:` in -note walled the WHOLE lead) ---

// TestObserveHardWallProseDoesNotWallLead is the exact failure repro. A hunt cycle recorded a
// CEILING-ARM wall on lead `bridge-ardagent-...`: the note carried the complete five-field wall
// vocabulary but explicitly said the lead stays open (Gate-0 artifact captured, package triage-ready).
// routeEscalation substring-matched the note, flipped the row to status=walled, and package-lint then
// refused the lint-clean package ("escalation lead is WALLED"). Recovery needed escalate-reopen.
func TestObserveHardWallProseDoesNotWallLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "arm-ceiling-lead"
	Observe(AttemptResult{Lead: lead, Surface: "RemoteManagement", Strategy: "trust-boundary-audit",
		Outcome: "crashed", Novel: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	if len(ListEscalations("open")) != 1 {
		t.Fatalf("setup: lead must be open before the ceiling-arm observation")
	}
	note := "ARM 5 system-trust-anchor: " + testRealHardWall + "; Lead stays open: package triage-ready, decoder lane untouched."
	Observe(AttemptResult{Lead: lead, Surface: "RemoteManagement", Strategy: "trust-boundary-audit",
		Outcome: "parsed", Note: note})
	if walled := ListEscalations("walled"); len(walled) != 0 {
		t.Fatalf("prose in -note must not wall a converted lead, got %+v", walled)
	}
	if open := ListEscalations("open"); len(open) != 1 || open[0].LeadKey != lead {
		t.Fatalf("lead must stay open, got %+v", open)
	}
}

// TestObserveTypedWallLeadStillWalls is the opposite edge: the neighboring VALID behaviour must
// survive. A producer that really means to terminate the lead sets the typed -wall-lead flag, and a
// complete five-field wall still closes the row exactly as before.
func TestObserveTypedWallLeadStillWalls(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "typed-wall-lead"
	Observe(AttemptResult{Lead: lead, Surface: "s", Strategy: "a",
		Outcome: "crashed", Novel: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Lead: lead, Surface: "s", Strategy: "a",
		Outcome: "parsed", WallLead: true, Note: testRealHardWall})
	walled := ListEscalations("walled")
	if len(walled) != 1 || walled[0].LeadKey != lead {
		t.Fatalf("typed -wall-lead with a complete five-field wall must still wall, got %+v", walled)
	}
}

// TestObserveTypedWallLeadRejectsWeakWall keeps the must-still-fail half: the typed flag is an
// opt-in to the wall ROUTE, not a bypass of the five-field completeness validator. "ran once,
// probably patched" stays open even when the producer asks for a lead wall.
func TestObserveTypedWallLeadRejectsWeakWall(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "typed-weak-wall"
	Observe(AttemptResult{Lead: lead, Surface: "s", Strategy: "a",
		Outcome: "crashed", Novel: true, FAR: "0x4141", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Lead: lead, Surface: "s", Strategy: "a",
		Outcome: "parsed", WallLead: true, Note: "hard_wall: ran once, probably patched"})
	if walled := ListEscalations("walled"); len(walled) != 0 {
		t.Fatalf("weak wall must stay open even with -wall-lead, got %+v", walled)
	}
	if len(ListEscalations("open")) != 1 {
		t.Fatalf("weak wall must leave the lead open")
	}
}

// TestFeedbackObservationClearsPreTargetPark is the RED case for the write-once
// pre-target park: `feedback observation -pre-target-blocked=false` is the typed
// assertion that the Apple target executed, and it must un-park the lead AND its
// yield alias. Before the fix the feedback path routed only
// ApplyFeedbackEscalationResourceState, which ignores rows without a
// resource-absence subtype, so the row stayed parked forever.
func TestFeedbackObservationClearsPreTargetPark(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("yield:pretarget-clear", "JavaScriptCore", "", "primitive ready")
	Observe(AttemptResult{
		Lead:                "pretarget-clear",
		Surface:             "JavaScriptCore",
		Strategy:            "reachable-parser-hot-target",
		Outcome:             "hold",
		Evidence:            "work/leads/pretarget-clear/evidence/no-change.txt",
		Note:                "TARGET_TRIGGER_SENT=0 GATE0_ARTIFACT=NONE",
		FailureSubtype:      "tart-vm",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("pre-target blocked lead must start parked")
	}

	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: time.Now().Unix() + 5, Kind: "observation", Lead: "pretarget-clear",
		Outcome: "parsed", FailureClass: "none", NextAction: "pivot",
		PreTargetBlockedSet: true, PreTargetBlocked: false,
	})
	alias := readEscalations()["yield:pretarget-clear"]
	if !alias.PreTargetBlockedSet || alias.PreTargetBlocked || alias.ResourceBlockerSubtype != "" {
		t.Fatalf("typed not-blocked observation must un-park the yield alias row: %+v", alias)
	}
	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "yield:pretarget-clear" {
		t.Fatalf("un-parked lead must become leaseable again: got %+v ok=%v", got, ok)
	}
}

// TestFeedbackObservationPreTargetClearIsTypedAndScoped is the opposite-edge
// test: rows that do NOT carry the typed not-blocked assertion, name a different
// lead, or were recorded BEFORE the park must leave the park intact.
func TestFeedbackObservationPreTargetClearIsTypedAndScoped(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("pretarget-keep", "AppleAVE2", "", "primitive ready")
	ApplyFeedbackEscalationResourceState(FeedbackRecord{
		Unix: 500, Kind: "observation", Lead: "pretarget-keep",
		FailureClass: "transient-infra", FailureSubtype: "device-absent",
		NextAction: "retry-later",
	})
	parked := readEscalations()["pretarget-keep"]
	if !parked.PreTargetBlocked || parked.ResourceBlockerSubtype != "device-absent" {
		t.Fatalf("setup: lead must be parked on device-absent: %+v", parked)
	}
	lastAttempt := parked.LastAttemptUnix

	// (a) says nothing about pre-target state
	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: lastAttempt + 10, Kind: "observation", Lead: "pretarget-keep",
		Outcome: "hold", FailureClass: "transient-infra",
	})
	// (b) asserts still-blocked
	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: lastAttempt + 11, Kind: "observation", Lead: "pretarget-keep",
		PreTargetBlockedSet: true, PreTargetBlocked: true,
	})
	// (c) not-blocked, but for a different lead
	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: lastAttempt + 12, Kind: "observation", Lead: "some-other-lead",
		PreTargetBlockedSet: true, PreTargetBlocked: false,
	})
	// (d) not-blocked, but recorded BEFORE the park
	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: lastAttempt - 1, Kind: "observation", Lead: "pretarget-keep",
		PreTargetBlockedSet: true, PreTargetBlocked: false,
	})
	// (e) not-blocked, but an ACTION row, not an observation
	ApplyFeedbackEscalationPreTargetState(FeedbackRecord{
		Unix: lastAttempt + 13, Kind: "action", Lead: "pretarget-keep",
		PreTargetBlockedSet: true, PreTargetBlocked: false,
	})

	still := readEscalations()["pretarget-keep"]
	if !still.PreTargetBlockedSet || !still.PreTargetBlocked || still.ResourceBlockerSubtype != "device-absent" {
		t.Fatalf("untyped/mismatched/stale rows must not un-park the lead: %+v", still)
	}
	if _, ok := NextEscalation("w0", 60); ok {
		t.Fatal("lead must stay parked for the scheduler")
	}
}

// TestSelfAuditLeadIsNotAGate0Escalation proves the structural fix that keeps the
// self-audit / coverage-recovery maintenance lane out of the distinct-victim
// escalation lifecycle. "yield:self-audit:coverage-flat" is APPLEWORM self-improvement
// work with no Apple boundary; before this guard it sat status=open forever and was
// advertised as resume-now depth-first work with a stale "retry after overseer patch"
// next-action even though its control-plane blocker was already resolved.
func TestSelfAuditLeadIsNotAGate0Escalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Exact failure repro: a self-audit maintenance lead (opened either bare or under
	// the yield: alias) must never surface as a Gate-0 escalation or be leased.
	OpenPrimitiveEscalation("self-audit:coverage-flat", "coverage recovery", "", "control-plane-repair-verification")
	OpenPrimitiveEscalation("yield:self-audit:coverage-watch", "coverage recovery", "", "control-plane-repair-verification")
	// Opposite edge: a real primitive escalation on the same store stays admitted.
	OpenPrimitiveEscalation("appleavd-clientclose-race-uaf", "AppleAVD", "", "primitive ready")

	if summary := EscalationSummary(); strings.Contains(summary, "self-audit:") {
		t.Fatalf("self-audit maintenance lane must not be advertised as resume-now escalation work: %s", summary)
	} else if !strings.Contains(summary, "appleavd-clientclose-race-uaf") {
		t.Fatalf("real primitive escalation must still surface: %s", summary)
	}

	got, ok := NextEscalation("w1", 60)
	if !ok || got.LeadKey != "appleavd-clientclose-race-uaf" {
		t.Fatalf("scheduler must skip self-audit maintenance lanes and lease the real primitive: got %+v ok=%v", got, ok)
	}
	// After the only real primitive is leased, no self-audit lane may be handed out.
	if next, ok := NextEscalation("w2", 60); ok {
		t.Fatalf("no self-audit maintenance lane may ever be leased as a Gate-0 escalation: got %+v", next)
	}
}

// A reached PRIMITIVE whose dossier's LAST attempt ended `rejected` (with no explicit supersession) is
// still unfinished CONVERSION work: the arm already produced a primitive, so one later non-artifact
// attempt must not retire it from recall/lease. Live 2026-10-2x: 3 of 4 open primitive arms were
// retired purely because their last attempt was `rejected`, and one dossier's own next_mutation
// literally read "PRIMITIVE REACHED: ...", so the finishing lane had nothing to serve.
func TestRejectedNonSupersededDossierKeepsPrimitiveArmEligible(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	const lead = "libheif-reencode-vram-leak"
	OpenPrimitiveEscalation(lead, "libheif decomp / heif.cpp", "libheif-reencode-vram-leak", "PRIMITIVE REACHED: unchecked av_read_frame return drives an OOB read")
	SetEscalationIdentity(lead, AttemptResult{Lead: lead, Strategy: "static-audit"})
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := LeadWorkspaceManifest{
		Version:     leadWorkspaceManifestVersion,
		LeadKey:     lead,
		Status:      "open",
		Surface:     "libheif decomp / heif.cpp",
		Strategy:    "static-audit",
		Method:      "static-audit",
		Location:    "libheif/decomp/heif.cpp:6238",
		UpdatedUnix: time.Now().Unix() + 1,
		LastOutcome: "rejected",
		LastNote:    "evaluated as no-bug on a sibling arm; the reached primitive still needs a distinct-victim artifact",
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	found := false
	for _, row := range ListEscalations("open") {
		if row.LeadKey == lead {
			found = true
		}
	}
	if !found {
		t.Fatalf("a reached primitive with a later non-superseded `rejected` dossier attempt must stay in open recall")
	}
	got, ok := NextEscalation("w", 60)
	if !ok || got.LeadKey != lead {
		t.Fatalf("scheduler must lease the still-open primitive arm: ok=%v got=%+v", ok, got)
	}
}

// A PRIMITIVE row is unfinished conversion work, not a stuck breadth lead, so it must not inherit the
// exponential stale sink tuned for breadth leads that cheap-skip forever. At asp=20 the exponential
// interval is 6h, so a 4h-old attempt is still "cooling down"; at the base interval (3h) the same row
// is free and re-leaseable. Without the fix a proven primitive waits hours for no reason.
func TestPrimitiveStageUsesBaseCooldownNotExponentialSink(t *testing.T) {
	now := time.Now().Unix()
	primitive := Escalation{LeadKey: "prim", Stage: StagePrimitive, Status: StatusOpen, AttemptsSinceProgress: 20, LastAttemptUnix: now - 4*3600}
	breadth := Escalation{LeadKey: "breadth", Stage: StageArtifact, Status: StatusOpen, AttemptsSinceProgress: 20, LastAttemptUnix: now - 4*3600}
	if EscalationCoolingDown(primitive, now) {
		t.Fatalf("a reached primitive must not sit out the exponential stale sink: remaining=%d", StaleCooldownRemaining(20, primitive.LastAttemptUnix, now))
	}
	if !EscalationCoolingDown(breadth, now) {
		t.Fatal("a non-primitive stale row must still honour the exponential backoff")
	}
}

// TestDeferStalledNoProgressRows pins the attempted-but-stalled rot handler: a lead attempted many
// times with zero progress for weeks, not resource-blocked, is deferred (recoverable); fresh,
// resource-blocked, shipped, and zero-attempt rows are all spared. This is the gap that let 8/10
// live artifact leads rot 40-75 days (2026-11-05).
func TestDeferStalledNoProgressRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	OpenEscalation("stalled-rotter", "lead:cd9660-rrip", "0x1", "/tmp/a.ips")
	OpenEscalation("fresh-attempted", "lead:fresh", "0x2", "/tmp/b.ips")
	OpenEscalation("resource-blocked-stalled", "lead:tartvm", "0x3", "/tmp/c.ips")
	OpenEscalation("submissions/shipped-stalled", "lead:ship", "0x4", "/tmp/d.ips")
	OpenEscalation("zero-attempt-old", "lead:zero", "0x5", "/tmp/e.ips")

	withEscalationLock(func() {
		m := readEscalations()
		old := now.Add(-40 * 24 * time.Hour).Unix()
		recent := now.Add(-2 * time.Hour).Unix()
		for key, e := range m {
			switch key {
			case "stalled-rotter":
				e.Attempts, e.AttemptsSinceProgress, e.LastProgressUnix = 15, 15, old
			case "fresh-attempted":
				e.Attempts, e.AttemptsSinceProgress, e.LastProgressUnix = 15, 15, recent
			case "resource-blocked-stalled":
				e.Attempts, e.AttemptsSinceProgress, e.LastProgressUnix = 15, 15, old
				e.PreTargetBlocked, e.ResourceBlockerSubtype = true, "tart-vm"
			case "submissions/shipped-stalled":
				e.Attempts, e.AttemptsSinceProgress, e.LastProgressUnix = 15, 15, old
			case "zero-attempt-old":
				e.Attempts, e.AttemptsSinceProgress, e.LastProgressUnix = 0, 0, old
			}
			m[key] = e
		}
		writeEscalations(m)
	})

	got := DeferStalledNoProgressRows(10, 30*24*time.Hour, 0)
	if got != 1 {
		t.Fatalf("expected exactly 1 stalled-no-progress deferral, got %d", got)
	}
	walled := ListEscalations("walled")
	if len(walled) != 1 || walled[0].LeadKey != "stalled-rotter" {
		t.Fatalf("expected only stalled-rotter deferred, got %+v", walled)
	}
	if walled[0].WallReason != autoBacklogDeferReason || !isAdministrativeParkReason(walled[0].WallReason) {
		t.Fatalf("stalled defer must use the recoverable administrative-park reason, got %q", walled[0].WallReason)
	}
	if len(ListEscalations("open")) != 4 {
		t.Fatalf("fresh, resource-blocked, shipped, and zero-attempt rows must all stay open, got %d", len(ListEscalations("open")))
	}
}

// servicedFixture writes n outcome events for lead at the given unix timestamps.
func servicedFixture(t *testing.T, lead string, unixes []int64) {
	t.Helper()
	f, err := os.OpenFile(outcomeFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open outcomes: %v", err)
	}
	defer f.Close()
	for _, u := range unixes {
		b, _ := json.Marshal(OutcomeEvent{Unix: u, Lead: lead})
		f.Write(append(b, '\n'))
	}
}

func servicedRow(t *testing.T, lead string) Escalation {
	t.Helper()
	for _, row := range ListEscalations("") {
		if row.LeadKey == lead {
			return row
		}
	}
	t.Fatalf("row %s missing", lead)
	return Escalation{}
}

func TestServicedRepairCountsOnlyPostBaselineEvents(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	opened := now - 100*3600
	bulk := now - 3600
	pre := []int64{opened - 500, opened - 400, opened - 300, opened - 200, opened - 100}
	post := []int64{opened + 1000, opened + 2000}
	zero, inflated, beyond := "serviced-zero", "serviced-inflated", "serviced-beyond"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			zero:     {LeadKey: zero, Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: opened},
			inflated: {LeadKey: inflated, Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: opened, Attempts: 7, AttemptsSinceProgress: 7, LastAttemptUnix: bulk},
			beyond:   {LeadKey: beyond, Status: StatusOpen, Stage: StagePrimitive, OpenedUnix: opened, Attempts: 9, AttemptsSinceProgress: 9, LastAttemptUnix: bulk},
		})
	})
	for _, lead := range []string{zero, inflated, beyond} {
		servicedFixture(t, lead, append(append([]int64{}, pre...), post...))
	}
	latest := post[1]

	DeferStaleBacklogRows(BacklogDeferStaleThreshold)
	// (a) zero-attempt row: total kept, asp only post-baseline, last attempt = latest event.
	if r := servicedRow(t, zero); r.Attempts != 7 || r.AttemptsSinceProgress != 2 || r.LastAttemptUnix != latest {
		t.Fatalf("zero-attempt repair wrong: %+v want attempts=7 asp=2 last=%d", r, latest)
	}
	// (b) already-inflated row corrected.
	if r := servicedRow(t, inflated); r.Attempts != 7 || r.AttemptsSinceProgress != 2 || r.LastAttemptUnix != latest {
		t.Fatalf("inflated correction wrong: %+v want attempts=7 asp=2 last=%d", r, latest)
	}
	// (c) real bumps beyond the ledger stay untouched.
	if r := servicedRow(t, beyond); r.Attempts != 9 || r.AttemptsSinceProgress != 9 || r.LastAttemptUnix != bulk {
		t.Fatalf("beyond-ledger row must be untouched: %+v", r)
	}
	// (d) idempotent second pass.
	snap := func() map[string]Escalation {
		out := map[string]Escalation{}
		for _, r := range ListEscalations("") {
			out[r.LeadKey] = r
		}
		return out
	}
	before := snap()
	DeferStaleBacklogRows(BacklogDeferStaleThreshold)
	after := snap()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("second pass changed rows:\nbefore=%+v\nafter=%+v", before, after)
	}
}

func TestNextEscalationMatchingExcludingTopLeasesSecond(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Chdir(root)

	OpenPrimitiveEscalation("apple-cve-cve-2026-90001-macos-kernel", "Kernel", "", "valid Apple conversion one")
	OpenPrimitiveEscalation("apple-cve-cve-2026-90002-macos-kernel", "Kernel", "", "valid Apple conversion two")

	top, ok := NextEscalationMatching("w", 60, nil)
	if !ok {
		t.Fatal("expected a top candidate")
	}
	ReleaseWorker("w")

	got, ok := NextEscalationMatching("w", 60, EscalationExcludeAdmit([]string{top.LeadKey}))
	if !ok || got.LeadKey == top.LeadKey || got.LeadKey == "" {
		t.Fatalf("excluding the top candidate must lease the next one: top=%q ok=%v got=%+v", top.LeadKey, ok, got)
	}
	if !LeaseLead(top.LeadKey, "checker", 60) {
		t.Fatal("the excluded candidate must not have been leased")
	}
}

func TestEscalationExcludeAdmitRejectsAliasTwins(t *testing.T) {
	admit := EscalationExcludeAdmit([]string{"yield:twin-lead"})
	for _, key := range []string{"twin-lead", "yield:twin-lead", "yield:yield:twin-lead"} {
		if admit(Escalation{LeadKey: key}) {
			t.Fatalf("alias twin %q of an excluded key must be rejected", key)
		}
	}
	if !admit(Escalation{LeadKey: "other-lead"}) {
		t.Fatal("unrelated lead must be admitted")
	}
	if EscalationExcludeAdmit(nil) != nil {
		t.Fatal("no excluded keys must yield a nil predicate so behaviour is unchanged")
	}
	if EscalationExcludeAdmit([]string{"  ", ""}) != nil {
		t.Fatal("blank excluded keys must yield a nil predicate")
	}
}

func TestRouteEscalationBoundaryHoldRequiresEvidence(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "ph1", Surface: "kext nowhere", Boundary: "user -> kernel (placeholder)", Note: "unverified"})
	if open := ListEscalations("open"); len(open) != 0 {
		t.Fatalf("evidence-free boundary hold must not open an escalation, got %+v", open)
	}
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "ph2", Surface: "daemon y", Boundary: "uid501 -> root", Evidence: "evidence/reach.txt", Note: "proven"})
	if open := ListEscalations("open"); len(open) != 1 {
		t.Fatalf("evidenced boundary hold must still open, got %+v", open)
	}
}

func TestRevokeInvalidRecordEscalation(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := filepath.Join(t.TempDir(), "audit.txt")
	if err := os.WriteFile(ev, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	OpenEscalation("garbled", "system\nproc:", "0x41", "")
	OpenEscalation("clean", "avchttp", "0x41", "")
	if ok, r := RevokeInvalidRecordEscalation("garbled", ""); ok || r != "evidence-required" {
		t.Fatalf("must require evidence, got %v %q", ok, r)
	}
	if ok, r := RevokeInvalidRecordEscalation("clean", ev); ok || r != "record-not-garbled" {
		t.Fatalf("clean real lead must not be revocable, got %v %q", ok, r)
	}
	if ok, r := RevokeInvalidRecordEscalation("garbled", ev); !ok {
		t.Fatalf("garbled row must revoke, got %q", r)
	}
	if len(ListEscalations("open")) != 1 {
		t.Fatalf("only the clean lead stays open")
	}
	// fabricated evidence reference: row text is clean but its Evidence file does not exist
	OpenEscalation("fab", "avchttp2", "0x41", filepath.Join(t.TempDir(), "no such τρόπος.pdf"))
	if ok, r := RevokeInvalidRecordEscalation("fab", ev); !ok {
		t.Fatalf("fabricated evidence ref must revoke, got %q", r)
	}
	// opposite edge: an existing evidence reference is a real lead and stays refused
	OpenEscalation("real", "avchttp3", "0x41", ev)
	if ok, r := RevokeInvalidRecordEscalation("real", ev); ok || r != "record-not-garbled" {
		t.Fatalf("existing evidence ref must stay refused, got %v %q", ok, r)
	}
}
