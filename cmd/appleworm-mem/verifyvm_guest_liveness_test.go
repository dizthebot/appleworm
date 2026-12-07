package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The exact failure this fix exists for: `tart run` dies in under a second and
// the boot poll used to keep probing for the whole deadline, then report
// boot_timeout with tart's own error string thrown away.
func TestWaitTartIPAbortsWhenGuestProcessExitsBeforeBoot(t *testing.T) {
	current := time.Unix(1788500000, 0)
	slept := time.Duration(0)
	sleep := func(d time.Duration) { current = current.Add(d); slept += d }
	probes := 0
	fakeTart := func(int, ...string) (string, error) {
		probes++
		return "", errors.New("signal: killed")
	}
	guestExit := func() (string, bool) {
		return "tart run exit status 1; Error Domain=VZErrorDomain Code=-9 Failed to get current host key", true
	}

	probe := waitTartIP("vm", 240*time.Second, fakeTart, sleep, func() time.Time { return current }, guestExit)

	if !probe.GuestExited {
		t.Fatalf("guest exit must be a typed field, got %+v", probe)
	}
	if probe.Booted {
		t.Fatalf("a dead guest may never report booted: %+v", probe)
	}
	if probes != 0 {
		t.Fatalf("liveness must abort BEFORE paying a tart ip probe, got %d probes", probes)
	}
	if slept != 0 {
		t.Fatalf("aborting must cost no boot deadline, slept %s", slept)
	}
	if !strings.Contains(probe.Evidence, "VZErrorDomain Code=-9") {
		t.Fatalf("tart's own output must survive into the evidence, got %q", probe.Evidence)
	}
	if probe.ObservedNoLease {
		t.Fatalf("a guest that never ran may not authorise the destructive lease-pool reset: %+v", probe)
	}
}

// Opposite edge 1: a LIVE guest that boots must still boot, and the liveness
// oracle must not shorten or perturb the normal path.
func TestWaitTartIPStillBootsWhileGuestIsAlive(t *testing.T) {
	current := time.Unix(1788500000, 0)
	sleep := func(d time.Duration) { current = current.Add(d) }
	calls := 0
	fakeTart := func(int, ...string) (string, error) {
		calls++
		if calls < 3 {
			return "", errors.New("no IP address found, is your VM running?")
		}
		return "192.168.64.7\n", nil
	}
	alive := func() (string, bool) { return "", false }

	probe := waitTartIP("vm", 240*time.Second, fakeTart, sleep, func() time.Time { return current }, alive)

	if !probe.Booted || probe.Evidence != "192.168.64.7" {
		t.Fatalf("a live guest must still boot, got %+v", probe)
	}
	if probe.GuestExited {
		t.Fatalf("a live guest must never be marked exited: %+v", probe)
	}
}

// Opposite edge 2: the one-shot lease-pool self-heal is gated on a guest that
// ACTUALLY RAN. A live guest that tart answered "no IP address found" for must
// still set ObservedNoLease so the existing recovery keeps working.
func TestWaitTartIPKeepsLeaseRecoveryForALiveGuest(t *testing.T) {
	current := time.Unix(1788500000, 0)
	sleep := func(d time.Duration) { current = current.Add(d) }
	fakeTart := func(int, ...string) (string, error) {
		return "no IP address found, is your VM running?", errors.New("exit status 1")
	}
	alive := func() (string, bool) { return "", false }

	probe := waitTartIP("vm", 20*time.Second, fakeTart, sleep, func() time.Time { return current }, alive)

	if probe.GuestExited || probe.Booted {
		t.Fatalf("live-but-leaseless guest misclassified: %+v", probe)
	}
	if !probe.ObservedNoLease {
		t.Fatalf("lease-pool self-heal admission regressed: %+v", probe)
	}
}

// Opposite edge 3: a nil liveness oracle (tests, or a caller that does not own
// the guest) degrades to the address-only behaviour, never to a false exit.
func TestWaitTartIPWithoutLivenessOracleNeverClaimsGuestExit(t *testing.T) {
	current := time.Unix(1788500000, 0)
	sleep := func(d time.Duration) { current = current.Add(d) }
	fakeTart := func(int, ...string) (string, error) { return "", errors.New("signal: killed") }

	probe := waitTartIP("vm", 10*time.Second, fakeTart, sleep, func() time.Time { return current }, nil)

	if probe.GuestExited {
		t.Fatalf("absence of a liveness oracle is not evidence the guest died: %+v", probe)
	}
}

func TestVerifyVMGUISessionEvidenceTypesAnAbsentAquaSession(t *testing.T) {
	evidence, absent := verifyVMGUISessionEvidence(
		"501",
		func() (string, error) { return "root\n", nil },
		func(string) error { return errors.New("exit status 125") },
		"user",
	)
	if !absent {
		t.Fatalf("console owner root + gui domain rc=125 is a provably absent session")
	}
	for _, want := range []string{"uid=501", `owner="root"`, "gui/501", "125"} {
		if !strings.Contains(evidence, want) {
			t.Fatalf("evidence must name both oracle values, missing %q in %q", want, evidence)
		}
	}
}

// Must-still-pass: a healthy session is NOT a blocker. A cheap filter that
// parks a working host is worse than the burn it replaces.
func TestVerifyVMGUISessionEvidenceAdmitsAHealthySession(t *testing.T) {
	if _, absent := verifyVMGUISessionEvidence(
		"501",
		func() (string, error) { return "user\n", nil },
		func(string) error { return nil },
		"user",
	); absent {
		t.Fatalf("console owner == invoker and gui domain rc=0 must admit the run")
	}
}

// Must-still-fail-open: a probe that could not run is NOT proof of absence.
// Otherwise a broken `stat` would park every verify-vm lane on this host.
func TestVerifyVMGUISessionEvidenceDoesNotInferAbsenceFromABrokenProbe(t *testing.T) {
	if _, absent := verifyVMGUISessionEvidence(
		"501",
		func() (string, error) { return "", errors.New("stat: No such file or directory") },
		func(string) error { return errors.New("exit status 125") },
		"user",
	); absent {
		t.Fatalf("an unavailable oracle may not be read as an absent session")
	}
	if _, absent := verifyVMGUISessionEvidence("", nil, nil, ""); absent {
		t.Fatalf("missing inputs may not be read as an absent session")
	}
}

// The typed pair matters, not the words: ApplyFeedbackEscalationResourceState
// parks a lead only for transient-infra + retry-later + a resource-absence
// subtype. boot_timeout's "fix VM infra" never satisfied it, which is why 34
// identical rows kept re-leasing.
func TestVerifyVMGuestFailureStatusesEmitTheEscalationParkPair(t *testing.T) {
	for _, status := range []string{"gui_session_absent", "guest_start_failed"} {
		if got := verifyVMFailureClass(status); got != "transient-infra" {
			t.Fatalf("%s failure class = %q, want transient-infra", status, got)
		}
		if got := verifyVMNextAction(status); got != "retry-later" {
			t.Fatalf("%s next action = %q, want the typed retry-later", status, got)
		}
	}
	// Opposite edge: neighbouring statuses keep their existing routing.
	if got := verifyVMNextAction("boot_timeout"); got != "fix VM infra" {
		t.Fatalf("boot_timeout next action regressed to %q", got)
	}
	if got := verifyVMFailureClass("crashed"); got != "none" {
		t.Fatalf("crashed failure class regressed to %q", got)
	}
	if got := verifyVMFailureClass("build_failed"); got != "invalid-command" {
		t.Fatalf("build_failed failure class regressed to %q", got)
	}
}
