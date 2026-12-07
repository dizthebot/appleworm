package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

func TestParseTartVMInventoryAcceptsJSONAndPlainList(t *testing.T) {
	jsonInv := parseTartVMInventory(`[{"name":"macos-26.5-25f71-sipon","state":"running"},{"Name":"macos-26.5-25f71-sipoff","State":"stopped"}]`)
	for _, name := range []string{"macos-26.5-25f71-sipon", "macos-26.5-25f71-sipoff"} {
		if !jsonInv.Names[name] {
			t.Fatalf("json inventory missing %s: %#v", name, jsonInv.Names)
		}
	}
	if !jsonInv.Running["macos-26.5-25f71-sipon"] || jsonInv.Running["macos-26.5-25f71-sipoff"] {
		t.Fatalf("json inventory running state mismatch: %#v", jsonInv.Running)
	}
	plainInv := parseTartVMInventory("Source Name State\nlocal macos-26.5-25f71-sipon stopped\nmacos-26.5-25f71-sipoff\n")
	for _, name := range []string{"macos-26.5-25f71-sipon", "macos-26.5-25f71-sipoff"} {
		if !plainInv.Names[name] {
			t.Fatalf("plain inventory missing %s: %#v", name, plainInv.Names)
		}
	}
	if plainInv.Names["Name"] || plainInv.Names["stopped"] {
		t.Fatalf("plain inventory kept table/header token: %#v", plainInv.Names)
	}
}

func TestTartVMHealthTreatsHostBuildDriftAsHardBlocker(t *testing.T) {
	isolateDoctorFeedback(t)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
	if ok || !hard {
		t.Fatalf("host build drift should be a hard blocker, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	for _, want := range []string{"macos-26.5-25f71-sipon build 25F71 != target 25F84", "macos-26.5-25f71-sipoff build 25F71 != target 25F84"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestTartVMHealthTreatsMissingConfiguredBaseAsHard(t *testing.T) {
	isolateDoctorFeedback(t)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || !hard {
		t.Fatalf("missing configured base should be hard, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "macos-26.5-25f71-sipon missing from tart list") {
		t.Fatalf("detail missing absent SIP-on base: %s", detail)
	}
}

func TestTartVMHealthPassesWhenConfiguredBasesMatchHost(t *testing.T) {
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", time.Now().Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", time.Now().Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("matching Tart inventory should pass, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartVMHealthRequiresFreshSuccessfulSmoke(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Add(-25*time.Hour).Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || !hard {
		t.Fatalf("stale smoke should block Tart health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "macos-26.5-25f71-sipon latest verify-vm smoke is stale") {
		t.Fatalf("detail missing stale smoke blocker: %s", detail)
	}
}

// TestTartVMHealthFindsSmokeBeyondTailWindow reproduces the 2026-08-01 incident
// where a valid but 24h-old smoke observation fell out of the doctor's 1000-record
// tail window because the autonomous loop wrote >1000 unrelated records in the gap.
// The doctor must still report "stale", never "no observation".
func TestTartVMHealthFindsSmokeBeyondTailWindow(t *testing.T) {
	now := time.Now()
	base := "macos-26.5-25f71-sipon"
	rows := []learning.FeedbackRecord{
		doctorSmokeRecord(base, "completed_no_crash", now.Add(-25*time.Hour).Unix()),
	}
	// Fill the log with enough unrelated records to push the smoke out of any
	// small tail window, matching the observed production churn.
	for i := 0; i < 1500; i++ {
		rows = append(rows, learning.FeedbackRecord{
			Unix:       now.Add(-time.Duration(i) * time.Second).Unix(),
			ID:         "filler-" + string(rune('a'+i%26)) + "-" + strconv.Itoa(i),
			Kind:       "observation",
			Lead:       "unrelated-lead-" + strconv.Itoa(i%3),
			ActionType: "verify",
			Outcome:    "completed_no_crash",
		})
	}
	writeDoctorFeedbackRows(t, rows...)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		base: true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || !hard {
		t.Fatalf("stale smoke should block Tart health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "has no verify-vm smoke observation") {
		t.Fatalf("doctor falsely reported missing smoke; detail=%s", detail)
	}
	if !strings.Contains(detail, "latest verify-vm smoke is stale") {
		t.Fatalf("detail missing stale smoke blocker: %s", detail)
	}
}

func TestTartVMHealthAcceptsLegacySmokeObservation(t *testing.T) {
	now := time.Now().Unix()
	writeDoctorFeedbackRows(t,
		doctorLegacySmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now),
		doctorLegacySmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("legacy smoke should keep deploy-compatible Tart health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartVMHealthLatestFailedSmokeBlocksOlderPass(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Add(-5*time.Minute).Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipon", "boot_timeout", now.Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || !hard {
		t.Fatalf("latest failed smoke should block Tart health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "macos-26.5-25f71-sipon latest verify-vm smoke outcome=boot_timeout") {
		t.Fatalf("detail missing latest failed smoke blocker: %s", detail)
	}
}

func TestTartVMHealthDefersTypedFleetContentionWithoutDegradingBaseHealth(t *testing.T) {
	now := time.Now()
	fleetFull := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	fleetFull.FailureSubtype = "tart-vm"
	fleetFull.OracleResult = "verify-vm status=error vm=appleworm-vm-70839 evidence=verify-vm run-slot contention: tart fleet full: running_vms=2 cap=2 running=iogpu-uaf-25f71,test-registry"
	fleetFull.PreTarget = true
	writeDoctorFeedbackRows(t,
		fleetFull,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("pre-target fleet contention should defer without degrading verified base health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "resource contention") || strings.Contains(detail, "tart fleet full") {
		t.Fatalf("resource availability belongs to runtime scheduling, not base health: %s", detail)
	}

	fleetFull.PreTarget = false
	writeDoctorFeedbackRows(t,
		fleetFull,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail = tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || hard || !strings.Contains(detail, "resource contention") {
		t.Fatalf("untyped legacy contention must remain visible for audit, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartVMHealthTreatsGuestReadinessTimeoutAsNonHardWarning(t *testing.T) {
	now := time.Now()
	envTimeout := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	envTimeout.OracleResult = "verify-vm status=error vm=appleworm-vm-70687 evidence=guest environment proof incomplete after 3m0s"
	writeDoctorFeedbackRows(t,
		envTimeout,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	blockerPath := filepath.Join(t.TempDir(), "tart-base-refresh.blocker.json")
	if err := os.WriteFile(blockerPath, []byte(`{
		"class": "sipoff-guest-agent-verify-failed",
		"host_version": "26.5",
		"host_build": "25F71",
		"reason": "SIP-off candidate did not expose Tart Guest Agent",
		"next_action": "repair SIP-off derivation"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath := tartRefreshBlockerPath
	tartRefreshBlockerPath = blockerPath
	t.Cleanup(func() { tartRefreshBlockerPath = oldPath })

	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || hard {
		t.Fatalf("guest readiness timeout should warn without hard-failing doctor, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "latest verify-vm smoke guest-readiness transient") {
		t.Fatalf("detail missing guest readiness transient: %s", detail)
	}
	if !strings.Contains(detail, "routed blocker=sipoff-guest-agent-verify-failed") {
		t.Fatalf("guest readiness transient must attach the exact structured Tart refresh blocker: %s", detail)
	}
}

func TestTartVMHealthDoesNotLetTransientSmokeFailureInvalidateRecentHealthySmoke(t *testing.T) {
	now := time.Now()
	envTimeout := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	envTimeout.OracleResult = "verify-vm status=error vm=appleworm-vm-70687 evidence=guest environment proof incomplete after 3m0s"
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Add(-5*time.Minute).Unix()),
		envTimeout,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)

	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("fresh healthy smoke should keep Tart health despite later transient smoke failure, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "guest-readiness transient") {
		t.Fatalf("transient smoke failure with fresh healthy proof should not warn: %s", detail)
	}
}

func TestTartVMHealthInterruptedPreTargetSmokeUsesRecentHealthyProof(t *testing.T) {
	now := time.Now()
	interrupted := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	interrupted.PreTarget = true
	interrupted.FailureSubtype = "harness-signal"
	interrupted.OracleResult = "verify-vm terminated by interrupt before writing its own observation"
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Add(-5*time.Minute).Unix()),
		interrupted,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon": true, "macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("pre-target interruption must not invalidate fresh guest proof: ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartVMHealthInterruptedPreTargetSmokeWithoutHealthyProofBlocks(t *testing.T) {
	now := time.Now()
	interrupted := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	interrupted.PreTarget = true
	interrupted.FailureSubtype = "harness-signal"
	interrupted.OracleResult = "verify-vm terminated by interrupt before writing its own observation"
	writeDoctorFeedbackRows(t, interrupted,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, _ := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon": true, "macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || !hard {
		t.Fatalf("interruption without guest proof must block: ok=%v hard=%v", ok, hard)
	}
}

func TestTartVMHealthDoesNotAttachRefreshBlockerForFleetContentionOnly(t *testing.T) {
	now := time.Now()
	fleetFull := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	fleetFull.FailureSubtype = "tart-vm"
	fleetFull.OracleResult = "verify-vm status=error evidence=verify-vm run-slot contention: tart fleet full: running_vms=2 cap=2"
	writeDoctorFeedbackRows(t,
		fleetFull,
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	blockerPath := filepath.Join(t.TempDir(), "tart-base-refresh.blocker.json")
	if err := os.WriteFile(blockerPath, []byte(`{
		"class": "host-exact-guest-agent-source-verify-failed",
		"host_version": "26.5",
		"host_build": "25F71",
		"reason": "candidate cloned from configured source did not verify",
		"next_action": "publish host-exact guest-agent source"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath := tartRefreshBlockerPath
	tartRefreshBlockerPath = blockerPath
	t.Cleanup(func() { tartRefreshBlockerPath = oldPath })

	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || hard {
		t.Fatalf("fleet contention should warn without hard-failing doctor, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "routed blocker=host-exact-guest-agent-source-verify-failed") {
		t.Fatalf("fleet-only resource warning must not inherit stale refresh blocker route: %s", detail)
	}
}

func TestTartVMHealthIgnoresReconcilerSynthesizedInvalidSmoke(t *testing.T) {
	now := time.Now()
	// Real successful smoke, then a later reconciler-synthesized "invalid" row for
	// the same base/lead (the LLM never wrote an observation before pairing-debt
	// grace). The phantom row must NOT be treated as the latest smoke outcome.
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Add(-10*time.Minute).Unix()),
		doctorReconcilerSmokeRecord("macos-26.5-25f71-sipon", now.Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("reconciler-synthesized invalid row must not poison Tart health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "outcome=invalid") {
		t.Fatalf("detail should not carry reconciler invalid outcome: %s", detail)
	}
}

func TestTartVMHealthRealBootTimeoutStillBlocksAfterReconcilerFix(t *testing.T) {
	now := time.Now()
	// Opposite edge: a genuine boot_timeout smoke (not reconciler-synthesized)
	// must still block, so the reconciler exclusion does not mask real failures.
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", now.Add(-10*time.Minute).Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipon", "boot_timeout", now.Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if ok || !hard {
		t.Fatalf("real boot_timeout must still block after reconciler fix, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "macos-26.5-25f71-sipon latest verify-vm smoke outcome=boot_timeout") {
		t.Fatalf("detail missing real boot_timeout blocker: %s", detail)
	}
}

func TestTartVMHealthRejectsUnselectedStaleManagedBase(t *testing.T) {
	isolateDoctorFeedback(t)
	ok, hard, detail := tartVMHealthFromInventory(currentHostLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5.2-25f84-sipon":  true,
		"macos-26.5.2-25f84-sipoff": true,
		"macos-26.5-25f71-sipon":    true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
	if ok || !hard {
		t.Fatalf("unselected stale managed base should be hard, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "macos-26.5-25f71-sipon is an unselected/stale APPLEWORM-managed macOS SIP base") {
		t.Fatalf("detail missing stale managed base: %s", detail)
	}
}

func TestTartVMHealthAllowsProtectedCVEVictimBase(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5.2-25f84-sipon", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("macos-26.5.2-25f84-sipoff", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("iogpu-uaf-25f71", "completed_no_crash", now.Unix()),
	)
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})
	ok, hard, detail := tartVMHealthFromInventory(lab, tartVMInventory{Names: map[string]bool{
		"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "iogpu-uaf-25f71": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
	if !ok || hard {
		t.Fatalf("typed protected CVE victim should be healthy, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartContainmentPosturePassesWithProfilesAndSourceContracts(t *testing.T) {
	ok, hard, detail := tartVMContainmentPostureFromInventory(profiledLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5.2-25f84-sipon":  true,
		"macos-26.5.2-25f84-sipoff": true,
	}}, tartContainmentSourceAudit{
		RawTartRunBackgroundBan: true,
		VerifyVMBackedPocRunner: true,
		ScrubbedPocRunnerEnv:    true,
	})
	if !ok || hard {
		t.Fatalf("containment posture should pass, ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	for _, want := range []string{"profiles=headless-min,gui-victim,network-victim,hardware-victim", "pocRunner=tart->verify-vm", "env=scrubbed"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestTartContainmentPostureFlagsUnmanagedRunningClone(t *testing.T) {
	ok, hard, detail := tartVMContainmentPostureFromInventory(profiledLabResources(), tartVMInventory{
		Names: map[string]bool{
			"macos-26.5.2-25f84-sipon": true,
			"appleworm-vm-orphan":           true,
		},
		Running: map[string]bool{"appleworm-vm-orphan": true},
	}, tartContainmentSourceAudit{
		RawTartRunBackgroundBan: true,
		VerifyVMBackedPocRunner: true,
		ScrubbedPocRunnerEnv:    true,
	})
	if ok || hard {
		t.Fatalf("unmanaged running clone should warn without hard-failing, ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "unmanaged_running_clones=appleworm-vm-orphan") {
		t.Fatalf("detail missing unmanaged clone: %s", detail)
	}
}

func TestTartContainmentPostureAllowsManagedVerifyVMClone(t *testing.T) {
	ok, hard, detail := tartVMContainmentPostureFromInventory(profiledLabResources(), tartVMInventory{
		Names: map[string]bool{
			"macos-26.5.2-25f84-sipon": true,
			"appleworm-vm-managed":          true,
		},
		Running:        map[string]bool{"appleworm-vm-managed": true},
		ManagedRunning: map[string]bool{"appleworm-vm-managed": true},
	}, tartContainmentSourceAudit{
		RawTartRunBackgroundBan: true,
		VerifyVMBackedPocRunner: true,
		ScrubbedPocRunnerEnv:    true,
	})
	if !ok || hard {
		t.Fatalf("managed verify-vm clone should not warn, ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "unmanaged_running_clones") {
		t.Fatalf("managed verify-vm clone reported as unmanaged: %s", detail)
	}
}

func TestManagedVerifyVMRunningClonesFromPS(t *testing.T) {
	out := `
 100 1 /bin/zsh -c ./bin/appleworm-mem verify-vm -sip-on -poc poc -run run
 101 100 ./bin/appleworm-mem verify-vm -sip-on -poc poc -run run
 102 101 /opt/homebrew/bin/tart run appleworm-vm-managed --no-graphics
 200 1 /opt/homebrew/bin/tart run appleworm-vm-orphan --no-graphics
`
	got := managedVerifyVMRunningClonesFromPS(out)
	if !got["appleworm-vm-managed"] {
		t.Fatalf("managed verify-vm clone not detected: %+v", got)
	}
	if got["appleworm-vm-orphan"] {
		t.Fatalf("orphan clone incorrectly marked managed: %+v", got)
	}
}

func TestTartContainmentPostureRejectsHostShares(t *testing.T) {
	lab := profiledLabResources()
	lab.Tart.Profiles[0].HostShares = []string{"/Users/example"}
	ok, hard, detail := tartVMContainmentPostureFromInventory(lab, tartVMInventory{}, tartContainmentSourceAudit{
		RawTartRunBackgroundBan: true,
		VerifyVMBackedPocRunner: true,
		ScrubbedPocRunnerEnv:    true,
	})
	if ok || !hard {
		t.Fatalf("profile host share should hard-fail, ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "host_shares") {
		t.Fatalf("detail missing host share blocker: %s", detail)
	}
}

func TestTartContainmentPostureRejectsMissingSourceContracts(t *testing.T) {
	ok, hard, detail := tartVMContainmentPostureFromInventory(profiledLabResources(), tartVMInventory{}, tartContainmentSourceAudit{})
	if ok || !hard {
		t.Fatalf("missing source contracts should hard-fail, ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	for _, want := range []string{"raw tart run background ban missing", "pocRunner Tart provider is not verify-vm backed", "pocRunner Tart provider does not scrub command environment"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestTartContainmentSourceAuditFindsCurrentContracts(t *testing.T) {
	audit := auditTartContainmentSource("../..")
	if !audit.RawTartRunBackgroundBan || !audit.VerifyVMBackedPocRunner || !audit.ScrubbedPocRunnerEnv {
		t.Fatalf("source audit missed current contracts: %+v", audit)
	}
}

func TestTartContainmentSourceAuditAcceptsEscapedTemplateBackticks(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "runner", "hunter-contracts.mjs"), "Never invoke raw \\`tart run\\` in background. Use \\${MEM} verify-vm for payloads.")
	writeTestFile(t, filepath.Join(root, "internal", "runners", "pocrunner", "tart.go"), "func NewTartRunner() { _ = \"verify-vm\"; _ = shared.ScrubEnv }\n")

	audit := auditTartContainmentSource(root)
	if !audit.RawTartRunBackgroundBan || !audit.VerifyVMBackedPocRunner || !audit.ScrubbedPocRunnerEnv {
		t.Fatalf("source audit failed to recognize escaped contracts: %+v", audit)
	}
}

func TestTartVMHealthReportsUnsmokedProtectedCVEVictimWithoutFailingGlobalHealth(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5.2-25f84-sipon", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("macos-26.5.2-25f84-sipoff", "completed_no_crash", now.Unix()),
	)
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})
	ok, hard, detail := tartVMHealthFromInventory(lab, tartVMInventory{Names: map[string]bool{
		"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "iogpu-uaf-25f71": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
	if !ok || hard {
		t.Fatalf("unsmoked optional CVE victim should stay explicit without failing global health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "optional_unready=iogpu-uaf-25f71 has no verify-vm smoke observation") {
		t.Fatalf("detail missing historical-base smoke blocker: %s", detail)
	}
}

func TestTartVMHealthRejectsArbitraryProtectedExtraBase(t *testing.T) {
	now := time.Now()
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5.2-25f84-sipon", "completed_no_crash", now.Unix()),
		doctorSmokeRecord("macos-26.5.2-25f84-sipoff", "completed_no_crash", now.Unix()),
	)
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "arbitrary-old-base")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "arbitrary-old-base", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "verify-sipoff", Status: "protected",
	})
	ok, hard, detail := tartVMHealthFromInventory(lab, tartVMInventory{Names: map[string]bool{
		"macos-26.5.2-25f84-sipon": true, "macos-26.5.2-25f84-sipoff": true, "arbitrary-old-base": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})
	if ok || !hard {
		t.Fatalf("arbitrary protected extra should remain hard, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartVMHealthIncludesMatchingRefreshBlocker(t *testing.T) {
	isolateDoctorFeedback(t)
	blockerPath := filepath.Join(t.TempDir(), "tart-base-refresh.blocker.json")
	if err := os.WriteFile(blockerPath, []byte(`{
		"class": "host-exact-guest-agent-source-verify-failed",
		"host_version": "26.5.2",
		"host_build": "25F84",
		"reason": "candidate cloned from configured source did not verify",
		"next_action": "publish host-exact guest-agent source"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath := tartRefreshBlockerPath
	tartRefreshBlockerPath = blockerPath
	t.Cleanup(func() { tartRefreshBlockerPath = oldPath })

	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})

	if ok || hard {
		t.Fatalf("expected non-hard host-exact source blocker from build drift, got ok=%v hard=%v detail=%s", ok, hard, detail)
	}
	for _, want := range []string{
		"routed blocker=host-exact-guest-agent-source-verify-failed",
		"candidate cloned from configured source did not verify",
		"next=publish host-exact guest-agent source",
	} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestTartVMHealthKeepsOtherRefreshBlockerClassesHard(t *testing.T) {
	isolateDoctorFeedback(t)
	blockerPath := filepath.Join(t.TempDir(), "tart-base-refresh.blocker.json")
	if err := os.WriteFile(blockerPath, []byte(`{
		"class": "softwareupdate-host-refresh-failed",
		"host_version": "26.5.2",
		"host_build": "25F84",
		"reason": "Failed to find SFR recovery volume",
		"next_action": "repair softwareupdate fallback"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath := tartRefreshBlockerPath
	tartRefreshBlockerPath = blockerPath
	t.Cleanup(func() { tartRefreshBlockerPath = oldPath })

	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5.2", Build: "25F84"})

	if ok || !hard {
		t.Fatalf("unexpected refresh blocker class must remain hard, got ok=%v hard=%v detail=%s", ok, hard, detail)
	}
	if !strings.Contains(detail, "routed blocker=softwareupdate-host-refresh-failed") {
		t.Fatalf("detail missing routed softwareupdate blocker: %s", detail)
	}
}

func TestTartRefreshBlockerIgnoresDifferentHostBuild(t *testing.T) {
	blockerPath := filepath.Join(t.TempDir(), "tart-base-refresh.blocker.json")
	if err := os.WriteFile(blockerPath, []byte(`{
		"class": "softwareupdate-host-refresh-failed",
		"host_version": "26.5.2",
		"host_build": "25F84",
		"reason": "old blocker"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := tartRefreshBlockerContextFromFile(blockerPath, doctorHostOS{Version: "26.5.2", Build: "25F85"}); got != "" {
		t.Fatalf("expected blocker for different build to be ignored, got %q", got)
	}
}

func testLabResources() labresources.Resources {
	return labresources.Resources{
		Version:     1,
		RuntimeHost: "m2",
		Tart: labresources.Tart{
			ClonePrefix:    "appleworm-vm",
			SIPOnBase:      "macos-26.5-25f71-sipon",
			SIPOffBase:     "macos-26.5-25f71-sipoff",
			ProtectedBases: []string{"macos-26.5-25f71-sipon", "macos-26.5-25f71-sipoff"},
			Bases: []labresources.Base{
				{Name: "macos-26.5-25f71-sipon", MacOSVersion: "26.5", Build: "25F71", SIP: "on", Status: "protected"},
				{Name: "macos-26.5-25f71-sipoff", MacOSVersion: "26.5", Build: "25F71", SIP: "off", Status: "protected"},
			},
		},
	}
}

func currentHostLabResources() labresources.Resources {
	return labresources.Resources{
		Version:     1,
		RuntimeHost: "m2",
		Tart: labresources.Tart{
			ClonePrefix:    "appleworm-vm",
			SIPOnBase:      "macos-26.5.2-25f84-sipon",
			SIPOffBase:     "macos-26.5.2-25f84-sipoff",
			ProtectedBases: []string{"macos-26.5.2-25f84-sipon", "macos-26.5.2-25f84-sipoff"},
			Bases: []labresources.Base{
				{Name: "macos-26.5.2-25f84-sipon", MacOSVersion: "26.5.2", Build: "25F84", SIP: "on", Status: "protected"},
				{Name: "macos-26.5.2-25f84-sipoff", MacOSVersion: "26.5.2", Build: "25F84", SIP: "off", Status: "protected"},
			},
		},
	}
}

func profiledLabResources() labresources.Resources {
	res := currentHostLabResources()
	res.Tart.Profiles = []labresources.TartVMProfile{
		{ID: "headless-min", Default: true, Graphics: false, Network: "guest-agent-only", AllowedFor: []string{"cpu-parser", "kernel-panic", "iokit"}},
		{ID: "gui-victim", Graphics: true, Network: "guest-agent-only", AllowedFor: []string{"quicklook-preview", "launchservices-gui"}},
		{ID: "network-victim", Graphics: false, Network: "target-required", AllowedFor: []string{"network-daemon", "hostile-server-reply"}},
		{ID: "hardware-victim", Graphics: false, Network: "hardware-required", AllowedFor: []string{"usb", "bluetooth", "dockchannel"}},
	}
	return res
}

func isolateDoctorFeedback(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "learning")
	learning.SetDataRoot(dir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	return dir
}

func writeDoctorFeedbackRows(t *testing.T, rows ...learning.FeedbackRecord) {
	t.Helper()
	dir := isolateDoctorFeedback(t)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "feedback.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, row := range rows {
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
}

func doctorSmokeRecord(base, outcome string, unix int64) learning.FeedbackRecord {
	return learning.FeedbackRecord{
		Unix:         unix,
		ID:           "smoke-" + base + "-" + outcome,
		Kind:         "observation",
		Lead:         "verify-vm:" + base,
		ActionType:   "verify",
		Outcome:      outcome,
		FailureClass: "none",
		OracleResult: "verify-vm status=" + outcome,
		MemoryWrite:  "verify-vm " + outcome,
		Smoke:        true,
	}
}

func doctorReconcilerSmokeRecord(base string, unix int64) learning.FeedbackRecord {
	// Mirrors ReconcileStaleFeedbackActions output: it copies the stale verify
	// action's Target (verifyVMSmokeRunCommand, so isTartVerifyVMSmokeObservation
	// matches) and stamps Oracle="feedback stale-action reconciler", Outcome=invalid.
	return learning.FeedbackRecord{
		Unix:         unix,
		ID:           "reconciled-" + base,
		Kind:         "observation",
		Lead:         "verify-vm:" + base,
		ActionType:   "verify",
		Target:       verifyVMSmokeRunCommand,
		Oracle:       "feedback stale-action reconciler",
		Outcome:      "invalid",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		OracleResult: "action crossed pairing-debt grace without matching observation after 49m9s without matching observation; original oracle=guest run + crash triage oracle",
		MemoryWrite:  "feedback stale-action reconciled; no vulnerability outcome changed",
	}
}

func doctorLegacySmokeRecord(base, outcome string, unix int64) learning.FeedbackRecord {
	rec := doctorSmokeRecord(base, outcome, unix)
	rec.Smoke = false
	rec.Target = verifyVMSmokeRunCommand
	return rec
}

func exemptLabResources(hostVersion, hostBuild string) labresources.Resources {
	res := testLabResources()
	// Pin the verification target to the shipping build the bases actually represent.
	// The host-exact exemption then waives the live-host match only while the host
	// remains on the exempted beta build.
	res.Tart.VerificationTarget = labresources.VerificationTarget{
		MacOSVersion: "26.5",
		Build:        "25F71",
		Reason:       "developer beta has no public IPSW",
	}
	res.Tart.HostExactExemption = labresources.HostExactExemption{
		HostVersion:   hostVersion,
		HostBuild:     hostBuild,
		PinnedToBuild: "25F71",
		Reason:        "developer beta has no public IPSW",
		ReviewAfter:   "2026-10-01",
	}
	return res
}

func TestTartVMHealthExemptionDowngradesHostDriftToWarning(t *testing.T) {
	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("macos-26.5-25f71-sipon", "completed_no_crash", time.Now().Unix()),
		doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", time.Now().Unix()),
	)
	ok, hard, detail := tartVMHealthFromInventory(exemptLabResources("27.0", "26A5388g"), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "27.0", Build: "26A5388g"})
	if hard {
		t.Fatalf("host drift under an exemption must not be a hard blocker, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if ok {
		t.Fatalf("host drift under an exemption must still be reported, got ok=%v detail=%q", ok, detail)
	}
	for _, want := range []string{"host-exact exempt:", "bases pinned to 25F71", "developer beta has no public IPSW", "review after 2026-10-01"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestTartVMHealthExemptionLapsesWhenHostMoves(t *testing.T) {
	isolateDoctorFeedback(t)
	// Exemption is pinned to 26A5388g; the host has moved on to 26A5401f, so the
	// waiver must stop applying and drift must be hard again.
	ok, hard, detail := tartVMHealthFromInventory(exemptLabResources("27.0", "26A5388g"), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "27.0", Build: "26A5401f"})
	if ok || !hard {
		t.Fatalf("exemption must lapse when the host build moves, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if strings.Contains(detail, "host-exact exempt:") {
		t.Fatalf("lapsed exemption must not annotate issues as exempt: %s", detail)
	}
}

func TestTartVMHealthExemptionRequiresBothVersionAndBuild(t *testing.T) {
	isolateDoctorFeedback(t)
	// Build alone must not waive the requirement.
	res := testLabResources()
	res.Tart.HostExactExemption = labresources.HostExactExemption{
		HostBuild: "26A5388g",
		Reason:    "half-configured exemption",
	}
	ok, hard, detail := tartVMHealthFromInventory(res, tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "27.0", Build: "26A5388g"})
	if ok || !hard {
		t.Fatalf("exemption without host_version must not apply, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestTartSmokeObservationRejectsLegacyCustomTargetSmoke(t *testing.T) {
	rec := learning.FeedbackRecord{Kind: "observation", Lead: "verify-vm:b", Smoke: true,
		Target: "/usr/bin/id; /bin/launchctl print system/com.apple.screensharing", Outcome: "run_error"}
	if isTartVerifyVMSmokeObservation(rec) {
		t.Fatal("smoke=true on a custom target probe must not count as Tart health smoke")
	}
	rec.Target = verifyVMSmokeRunCommand
	if !isTartVerifyVMSmokeObservation(rec) {
		t.Fatal("built-in smoke target must count")
	}
	rec.Target = "printf 'verify-vm smoke completed\\n'; sw_vers; csrutil status"
	if !isTartVerifyVMSmokeObservation(rec) {
		t.Fatal("historical built-in smoke target must count")
	}
	rec.Target = ""
	if !isTartVerifyVMSmokeObservation(rec) {
		t.Fatal("smoke=true with empty target must count")
	}
}
