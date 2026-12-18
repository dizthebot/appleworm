package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

func TestPersistVerifyVMPoCPreservesExactInput(t *testing.T) {
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if path, hash, err := persistVerifyVMPoC("vm-test", "", nil); err != nil || path != "" || hash != "" {
		t.Fatalf("smoke input created evidence: path=%q hash=%q err=%v", path, hash, err)
	}
	data := []byte{0, 1, 2, 255}
	path, hash, err := persistVerifyVMPoC("vm-test", "producer.bin", data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("snapshot mismatch: %v, %v", got, err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(data)); hash != want {
		t.Fatalf("hash=%s want=%s", hash, want)
	}
	if err := os.RemoveAll("work"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("work", []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := persistVerifyVMPoC("vm-test", "producer.bin", data); err == nil {
		t.Fatal("missing evidence directory must reject PoC run")
	}
}

func TestTartCommandEnvUsesStableGuardLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	env := tartCommandEnv([]string{"PATH=/usr/bin", "APPLEWORM_TART_LOCKDIR=/unwritable/home/lock"})
	want := "APPLEWORM_TART_LOCKDIR=" + filepath.Join("/tmp", fmt.Sprintf("appleworm-tart-%d", os.Getuid()), "appleworm-tart-store.lock.d")
	if !slices.Contains(env, want) {
		t.Fatalf("tart command env missing shared writable guard lock %q: %v", want, env)
	}
	if strings.Contains(strings.Join(env, "\n"), tmp) {
		t.Fatalf("default Tart lock must not depend on per-process TMPDIR %q: %v", tmp, env)
	}
	if slices.Contains(env, "APPLEWORM_TART_LOCKDIR=/unwritable/home/lock") {
		t.Fatalf("stale guard lock override survived: %v", env)
	}
	if !slices.Contains(env, "APPLEWORM_TART_LIFECYCLE_LOCK_HELD=1") {
		t.Fatalf("verify-vm child Tart commands must reuse the held lifecycle lock: %v", env)
	}
}

func TestTartLockPathDoesNotUseManagedHomeByDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", "")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	got := tartLockPath("store.lock")
	if strings.HasPrefix(got, filepath.Join(home, ".tart")) {
		t.Fatalf("default Tart lock must not use managed HOME: %q", got)
	}
	if strings.HasPrefix(got, tmp) {
		t.Fatalf("default Tart lock must not use per-process TMPDIR: %q", got)
	}
	want := filepath.Join("/tmp", fmt.Sprintf("appleworm-tart-%d", os.Getuid()), "store.lock")
	if got != want {
		t.Fatalf("default Tart lock mismatch: got %q want %q", got, want)
	}
}

func TestTartLockPathAllowsExplicitStableRoot(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", root)
	if got, want := tartLockPath("store.lock"), filepath.Join(root, "store.lock"); got != want {
		t.Fatalf("tart lock root mismatch: got %q want %q", got, want)
	}
}

func TestVerifyVMMaxConcurrentDefaultsToOneGuest(t *testing.T) {
	// Hermetic: the built-in default is under test, not the repo's tuned tart.max_concurrent.
	t.Setenv(labresources.EnvConfigPath, filepath.Join(t.TempDir(), "absent.yaml"))
	t.Setenv("APPLEWORM_TART_MAX_RUNNING", "")
	t.Setenv("APPLEWORM_VERIFY_VM_MAX_CONCURRENT", "")
	if got := verifyVMMaxConcurrent(); got != 1 {
		t.Fatalf("default max concurrent=%d, want 1 to preserve guest-agent readiness on the M2", got)
	}

	t.Setenv("APPLEWORM_VERIFY_VM_MAX_CONCURRENT", "invalid")
	if got := verifyVMMaxConcurrent(); got != 1 {
		t.Fatalf("invalid override max concurrent=%d, want safe default 1", got)
	}

	t.Setenv("APPLEWORM_VERIFY_VM_MAX_CONCURRENT", "2")
	if got := verifyVMMaxConcurrent(); got != 2 {
		t.Fatalf("explicit override max concurrent=%d, want 2", got)
	}
}

func TestVerifyVMRunSlotIsStableAcrossProcessTempDirs(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", root)
	t.Setenv("TMPDIR", t.TempDir())

	unlock, err := lockVerifyVMRunSlot(1, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("first run-slot acquisition: %v", err)
	}
	defer unlock()

	// launchd, sudo, and interactive processes commonly receive different TMPDIRs.
	// They must still contend on the same host-wide per-UID Tart capacity slot.
	t.Setenv("TMPDIR", t.TempDir())
	secondUnlock, err := lockVerifyVMRunSlot(1, 50*time.Millisecond)
	if err == nil {
		secondUnlock()
		t.Fatal("second TMPDIR acquired an independent run slot; capacity gate split by environment")
	}
}

func TestTartNetworkPreflightShellRepairsHostNetworkPath(t *testing.T) {
	script := tartNetworkPreflightShell()
	for _, want := range []string{
		"disable system/homebrew.mxcl.socket_vmnet",
		"bootout system /Library/LaunchDaemons/homebrew.mxcl.socket_vmnet.plist",
		"enable system/com.apple.bootpd",
		"APPLEWORM_TART_DHCP_LEASE_RESET_THRESHOLD",
		"APPLEWORM_TART_DHCP_LEASE_FORCE_RESET",
		"/var/db/dhcpd_leases",
		// The reset threshold is derived from the observed vmnet pool, not a
		// calibrated constant; behaviour is covered by
		// TestTartNetworkPreflightDerivesThresholdFromObservedPool.
		"derived_threshold",
		"reset $reason DHCP leases",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("tart network preflight shell missing %q:\n%s", want, script)
		}
	}
}

func TestVerifyVMLifecycleKeepsStoreLockThroughCleanup(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	text := string(src)
	cleanup := strings.Index(text, "defer cleanup()")
	unlock := strings.Index(text, "defer unlock()")
	if cleanup < 0 || unlock < 0 || unlock > cleanup {
		t.Fatalf("cleanup must run while the Tart store lock is held")
	}
	if strings.Contains(text[:cleanup], "unlock() // release before the long boot/run") {
		t.Fatalf("verify-vm releases the Tart store lock before boot/run/cleanup")
	}
}

func TestVerifyVMStoreLockIsBoundedAndNeverFallsThroughUnlocked(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	lockStart := strings.Index(string(src), "func lockVerifyBase()")
	reapStart := strings.Index(string(src), "func reapOrphanClones(")
	if lockStart < 0 || reapStart <= lockStart {
		t.Fatalf("cannot locate lockVerifyBase body")
	}
	body := string(src[lockStart:reapStart])
	if !strings.Contains(body, `tartLockPath("appleworm-tart-store.lock.d")`) {
		t.Fatalf("verify-vm must acquire the same lock object as tart-guard:\n%s", body)
	}
	if strings.Contains(body, "proceed") || strings.Contains(body, "LOCK_NB") {
		t.Fatalf("store lock may fall through and mutate Tart state unlocked:\n%s", body)
	}
	if !strings.Contains(body, "return func() {}, fmt.Errorf") {
		t.Fatalf("bounded store-lock wait must return an error instead of proceeding unlocked:\n%s", body)
	}
}

func TestVerifyVMPhaseOutputIsStructuredAndImmediate(t *testing.T) {
	var out bytes.Buffer
	verifyVMEmitPhase(&out, "fleet-wait", map[string]any{
		"target_trigger_sent": false,
		"cleanup_complete":    false,
	})
	got := out.String()
	for _, want := range []string{`"type":"verify-vm-phase"`, `"phase":"fleet-wait"`, `"target_trigger_sent":false`, `"cleanup_complete":false`} {
		if !strings.Contains(got, want) {
			t.Fatalf("phase output missing %s: %q", want, got)
		}
	}
}

func TestVerifyVMStoreLockTimesOutWithoutRemovingLiveOwner(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", root)
	lockPath := filepath.Join(root, "appleworm-tart-store.lock.d")
	if err := os.MkdirAll(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockPath, "owner.pid"), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	unlock, err := lockVerifyBaseWithin(40 * time.Millisecond)
	if err == nil {
		unlock()
		t.Fatal("live owner lock unexpectedly acquired")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("store-lock deadline overran: %s", elapsed)
	}
	if _, statErr := os.Stat(filepath.Join(lockPath, "owner.pid")); statErr != nil {
		t.Fatalf("timed-out waiter removed live owner: %v", statErr)
	}
}

func TestVerifyVMRecordsPairedActionAndObservation(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	reconcileAfter := time.Now().Add(75 * time.Minute).Truncate(time.Second)

	actionID, err := recordVerifyVMAction("macos-26.5-25f71-sipoff", "/tmp/poc.c", "echo trigger", false, reconcileAfter)
	if err != nil {
		t.Fatalf("recordVerifyVMAction: %v", err)
	}

	recordVerifyVMFeedback("macos-26.5-25f71-sipoff", "/tmp/poc.c", "echo trigger", map[string]any{
		"vm":                 "appleworm-vm-1234",
		"status":             "completed_no_crash",
		"run_output":         "guest ran cleanly",
		"feedback_action_id": actionID,
	})

	records := learning.FeedbackRecords(10)
	if len(records) != 2 {
		t.Fatalf("expected 2 feedback records, got %d: %+v", len(records), records)
	}
	if records[0].Kind != "action" || records[1].Kind != "observation" {
		t.Fatalf("unexpected record kinds: %+v", records)
	}
	if records[0].ID == "" || records[0].ID != records[1].ID {
		t.Fatalf("pairing id mismatch: action=%q observation=%q", records[0].ID, records[1].ID)
	}
	if records[0].ReconcileAfterUnix != reconcileAfter.Unix() {
		t.Fatalf("action deadline=%d want %d", records[0].ReconcileAfterUnix, reconcileAfter.Unix())
	}

	stats := learning.FeedbackStatsFor(10)
	if stats.Total != 2 || stats.Actions != 1 || stats.Observations != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.MissingID != 0 || stats.UnpairedActions != 0 || stats.UnpairedObservations != 0 {
		t.Fatalf("feedback not paired cleanly: %+v", stats)
	}
	if stats.ByFailureClass["none"] != 1 {
		t.Fatalf("unexpected failure-class stats: %+v", stats.ByFailureClass)
	}
}

func TestVerifyVMFeedbackFallsBackToRunOutputWhenEvidenceIsAbsent(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	actionID, err := recordVerifyVMAction("macos-26.5.2-25f84-sipon", "", "false", false)
	if err != nil {
		t.Fatalf("recordVerifyVMAction: %v", err)
	}

	recordVerifyVMFeedback("macos-26.5.2-25f84-sipon", "", "false", map[string]any{
		"vm":                 "appleworm-vm-1234",
		"status":             "run_error",
		"run_output":         "PRETARGET_BLOCKER=gui-session",
		"feedback_action_id": actionID,
	})

	record := learning.FeedbackRecords(1)[0]
	if !strings.Contains(record.OracleResult, "evidence=PRETARGET_BLOCKER=gui-session") {
		t.Fatalf("missing run_output fallback in oracle result: %q", record.OracleResult)
	}
	if strings.Contains(record.OracleResult, "<nil>") || record.Artifact == "<nil>" {
		t.Fatalf("missing optional fields leaked as <nil>: %+v", record)
	}
}

func TestVerifyVMFeedbackPrefersExplicitEvidenceOverRunOutput(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	actionID, err := recordVerifyVMAction("macos-26.5.2-25f84-sipon", "", "false", false)
	if err != nil {
		t.Fatalf("recordVerifyVMAction: %v", err)
	}

	recordVerifyVMFeedback("macos-26.5.2-25f84-sipon", "", "false", map[string]any{
		"vm":                 "appleworm-vm-1234",
		"status":             "run_error",
		"evidence":           "work/verify-vm-evidence/trigger.log",
		"run_output":         "fallback must not replace explicit evidence",
		"ips":                "work/verify-vm-evidence/crash.ips",
		"feedback_action_id": actionID,
	})

	record := learning.FeedbackRecords(1)[0]
	if !strings.Contains(record.OracleResult, "evidence=work/verify-vm-evidence/trigger.log") {
		t.Fatalf("explicit evidence was not preserved: %q", record.OracleResult)
	}
	if strings.Contains(record.OracleResult, "fallback must not replace") {
		t.Fatalf("run_output replaced explicit evidence: %q", record.OracleResult)
	}
	if record.Artifact != "work/verify-vm-evidence/crash.ips" {
		t.Fatalf("artifact=%q, want explicit IPS path", record.Artifact)
	}
}

func TestVerifyVMRunFailureClassifiesDeadlineSeparatelyFromCommandFailure(t *testing.T) {
	status, subtype := verifyVMRunFailure(context.DeadlineExceeded)
	if status != "timeout" || subtype != "target-deadline" {
		t.Fatalf("deadline status=%q subtype=%q, want timeout/target-deadline", status, subtype)
	}
	if got := verifyVMFailureClass(status); got != "transient-infra" {
		t.Fatalf("deadline failure class=%q, want transient-infra", got)
	}
	if got := verifyVMNextAction(status); !strings.Contains(got, "rotate method") {
		t.Fatalf("deadline next action=%q, want method rotation", got)
	}

	status, subtype = verifyVMRunFailure(errors.New("exit status 2"))
	if status != "run_error" || subtype != "" {
		t.Fatalf("ordinary failure status=%q subtype=%q, want run_error/empty", status, subtype)
	}
}

func TestVerifyVMFailureClassSeparatesCommandFailuresFromInfrastructure(t *testing.T) {
	for _, status := range []string{"build_failed", "run_error"} {
		if got := verifyVMFailureClass(status); got != "invalid-command" {
			t.Errorf("status=%q failure class=%q, want invalid-command", status, got)
		}
	}

	for _, status := range []string{"boot_timeout", "timeout", "error"} {
		if got := verifyVMFailureClass(status); got != "transient-infra" {
			t.Errorf("status=%q failure class=%q, want transient-infra", status, got)
		}
	}

	for _, status := range []string{"completed_no_crash", "crashed", "crashed_unverified"} {
		if got := verifyVMFailureClass(status); got != "none" {
			t.Errorf("status=%q failure class=%q, want none", status, got)
		}
	}
}

func TestGuestExecPreservesDeadlineCause(t *testing.T) {
	tmp := t.TempDir()
	tart := filepath.Join(tmp, "tart")
	if err := os.WriteFile(tart, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tmp+":"+os.Getenv("PATH"))

	_, err := guestExec("test-vm", 1, "echo never")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("guestExec error=%v, want wrapped context deadline", err)
	}
}

func TestVerifyVMPushPoCStreamsDataOverStdin(t *testing.T) {
	tmp := t.TempDir()
	tart := filepath.Join(tmp, "tart")
	argsPath := filepath.Join(tmp, "args.txt")
	stdinPath := filepath.Join(tmp, "stdin.bin")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %s
cat > %s
`, shellQuote(argsPath), shellQuote(stdinPath))
	if err := os.WriteFile(tart, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tmp+":"+os.Getenv("PATH"))

	payload := bytes.Repeat([]byte("A"), 2*1024*1024)
	out, err := guestPushFile("test-vm", 5, "/tmp/big-poc.tgz", payload)
	if err != nil {
		t.Fatalf("guestPushFile returned output=%q error=%v", out, err)
	}
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"exec", "-i", "test-vm", "sh", "-lc", "cat > /tmp/big-poc.tgz"} {
		if !strings.Contains(string(args), want) {
			t.Fatalf("tart args missing %q:\n%s", want, args)
		}
	}
	if strings.Contains(string(args), string(payload[:64])) {
		t.Fatalf("payload bytes leaked into tart argv")
	}
	got, err := os.ReadFile(stdinPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("stdin payload mismatch: got %d bytes want %d", len(got), len(payload))
	}
}

func TestFinishVerifyVMRunCleansUpBeforeExit(t *testing.T) {
	learning.SetDataRoot(t.TempDir())

	actionID, err := recordVerifyVMAction("macos-26.5-25f71-sipoff", "", "echo ok", false)
	if err != nil {
		t.Fatalf("recordVerifyVMAction: %v", err)
	}

	var events []string
	finishVerifyVMRun("macos-26.5-25f71-sipoff", "", "echo ok", map[string]any{
		"vm":                 "appleworm-vm-1234",
		"status":             "completed_no_crash",
		"feedback_action_id": actionID,
	}, 0, func() {
		events = append(events, "emit")
	}, func() {
		events = append(events, "cleanup")
	}, func(code int) {
		events = append(events, fmt.Sprintf("exit:%d", code))
	})

	want := []string{"cleanup", "emit", "exit:0"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("finish order mismatch: got %v want %v", events, want)
	}

	stats := learning.FeedbackStatsFor(10)
	if stats.UnpairedActions != 0 || stats.UnpairedObservations != 0 || stats.MissingMemoryWrite != 0 {
		t.Fatalf("finish did not preserve feedback health: %+v", stats)
	}
}

func TestCleanupVerifyVMCloneDeletesUnlessKept(t *testing.T) {
	var calls []string
	killed := false
	fakeTart := func(secs int, args ...string) (string, error) {
		calls = append(calls, fmt.Sprintf("%d:%s", secs, strings.Join(args, " ")))
		return "", nil
	}

	cleanupVerifyVMClone(false, "appleworm-vm-1234", func() {
		killed = true
	}, fakeTart)

	want := []string{"30:stop appleworm-vm-1234", "60:delete appleworm-vm-1234"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("cleanup calls mismatch: got %v want %v", calls, want)
	}
	if !killed {
		t.Fatalf("expected run process kill hook to be called")
	}

	calls = nil
	killed = false
	cleanupVerifyVMClone(true, "appleworm-vm-1234", func() {
		killed = true
	}, fakeTart)
	if len(calls) != 0 || killed {
		t.Fatalf("keep=true should skip cleanup, calls=%v killed=%v", calls, killed)
	}
}

func TestCleanupVerifyVMCloneRetriesTransientStopAndDeleteFailures(t *testing.T) {
	var calls []string
	stopAttempts := 0
	deleteAttempts := 0
	fakeTart := func(secs int, args ...string) (string, error) {
		calls = append(calls, fmt.Sprintf("%d:%s", secs, strings.Join(args, " ")))
		switch args[0] {
		case "stop":
			stopAttempts++
			if stopAttempts == 1 {
				return "busy", fmt.Errorf("exit status 1")
			}
		case "delete":
			deleteAttempts++
			if deleteAttempts == 1 {
				return "still running", fmt.Errorf("exit status 1")
			}
		}
		return "", nil
	}

	if err := cleanupVerifyVMClone(false, "appleworm-vm-1234", func() {}, fakeTart); err != nil {
		t.Fatalf("transient cleanup failure was not recovered: %v", err)
	}
	if stopAttempts != 2 || deleteAttempts != 2 {
		t.Fatalf("cleanup attempts stop=%d delete=%d calls=%v, want 2 each", stopAttempts, deleteAttempts, calls)
	}
}

func TestCleanupVerifyVMCloneReturnsPersistentFailure(t *testing.T) {
	fakeTart := func(_ int, args ...string) (string, error) {
		return "permission denied", fmt.Errorf("%s failed", args[0])
	}
	err := cleanupVerifyVMClone(false, "appleworm-vm-1234", func() {}, fakeTart)
	if err == nil || !strings.Contains(err.Error(), "appleworm-vm-1234") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("persistent cleanup failure not surfaced with clone evidence: %v", err)
	}
}

func TestCleanupVerifyVMCloneDeletesAlreadyStoppedVM(t *testing.T) {
	var calls []string
	fakeTart := func(_ int, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "stop" {
			return `VM "appleworm-vm-1234" is not running`, fmt.Errorf("exit status 2")
		}
		return "", nil
	}
	if err := cleanupVerifyVMClone(false, "appleworm-vm-1234", func() {}, fakeTart); err != nil {
		t.Fatalf("already-stopped clone should still be deleted: %v", err)
	}
	if !slices.Contains(calls, "delete appleworm-vm-1234") {
		t.Fatalf("already-stopped clone was not deleted: calls=%v", calls)
	}
}

func TestCloneTartVMWithRetryExtendsUtimesEPERM(t *testing.T) {
	cloneAttempts := 0
	deletes := 0
	var sleeps []time.Duration
	fakeTart := func(secs int, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "delete" {
			deletes++
			return "", nil
		}
		if len(args) > 0 && args[0] == "clone" {
			cloneAttempts++
			if cloneAttempts < 5 {
				return "utimes(2) failed: Operation not permitted ", fmt.Errorf("exit status 1")
			}
			return "cloned", nil
		}
		t.Fatalf("unexpected tart call secs=%d args=%v", secs, args)
		return "", nil
	}

	out, err, attempts := cloneTartVMWithRetry("base", "vm", fakeTart, func(d time.Duration) {
		sleeps = append(sleeps, d)
	})
	if err != nil || out != "cloned" || attempts != 5 {
		t.Fatalf("clone result out=%q err=%v attempts=%d", out, err, attempts)
	}
	if cloneAttempts != 5 || deletes != 4 {
		t.Fatalf("cloneAttempts=%d deletes=%d, want 5/4", cloneAttempts, deletes)
	}
	wantSleeps := []time.Duration{2 * time.Second, 4 * time.Second, 10 * time.Second, 20 * time.Second}
	if !reflect.DeepEqual(sleeps, wantSleeps) {
		t.Fatalf("sleeps=%v want %v", sleeps, wantSleeps)
	}
}

func TestCloneTartVMWithRetryKeepsNormalFailuresShort(t *testing.T) {
	cloneAttempts := 0
	var sleeps []time.Duration
	fakeTart := func(secs int, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "delete" {
			return "", nil
		}
		if len(args) > 0 && args[0] == "clone" {
			cloneAttempts++
			return "ordinary clone failure ", fmt.Errorf("exit status 1")
		}
		t.Fatalf("unexpected tart call secs=%d args=%v", secs, args)
		return "", nil
	}

	out, err, attempts := cloneTartVMWithRetry("base", "vm", fakeTart, func(d time.Duration) {
		sleeps = append(sleeps, d)
	})
	if err == nil || !strings.Contains(out, "ordinary clone failure") || attempts != 3 {
		t.Fatalf("clone result out=%q err=%v attempts=%d", out, err, attempts)
	}
	if cloneAttempts != 3 {
		t.Fatalf("cloneAttempts=%d want 3", cloneAttempts)
	}
	wantSleeps := []time.Duration{2 * time.Second, 4 * time.Second}
	if !reflect.DeepEqual(sleeps, wantSleeps) {
		t.Fatalf("sleeps=%v want %v", sleeps, wantSleeps)
	}
}

func TestVerifyVMBuildCommandAddsWritableSwiftCaches(t *testing.T) {
	got := verifyVMBuildCommand("swiftc /tmp/rtfd_attachment_probe.swift -o /tmp/rtfd_attachment_probe")

	for _, want := range []string{
		"mkdir -p /tmp/appleworm-build-cache/xdg /tmp/appleworm-build-cache/clang-module /tmp/appleworm-build-cache/swift-module",
		"export XDG_CACHE_HOME=/tmp/appleworm-build-cache/xdg CLANG_MODULE_CACHE_PATH=/tmp/appleworm-build-cache/clang-module SWIFT_MODULE_CACHE_PATH=/tmp/appleworm-build-cache/swift-module",
		"swiftc -module-cache-path /tmp/appleworm-build-cache/swift-module /tmp/rtfd_attachment_probe.swift -o /tmp/rtfd_attachment_probe",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("wrapped build missing %q:\n%s", want, got)
		}
	}
}

func TestVerifyVMBuildCommandPreservesExplicitSwiftModuleCache(t *testing.T) {
	got := verifyVMBuildCommand("swiftc -module-cache-path /tmp/custom /tmp/p.swift -o /tmp/p")

	if strings.Count(got, "-module-cache-path") != 1 {
		t.Fatalf("explicit module cache flag duplicated:\n%s", got)
	}
	if !strings.Contains(got, "swiftc -module-cache-path /tmp/custom /tmp/p.swift -o /tmp/p") {
		t.Fatalf("explicit module cache command not preserved:\n%s", got)
	}
}

func TestVerifyVMBuildCommandLeavesNonSwiftCommandShape(t *testing.T) {
	got := verifyVMBuildCommand("clang /tmp/poc.c -o /tmp/poc")

	if strings.Contains(got, "-module-cache-path") {
		t.Fatalf("non-Swift command received Swift-only flag:\n%s", got)
	}
	if !strings.HasSuffix(got, " && set -e; clang /tmp/poc.c -o /tmp/poc") {
		t.Fatalf("non-Swift command shape changed unexpectedly:\n%s", got)
	}
	if !strings.Contains(got, "CLANG_MODULE_CACHE_PATH=/tmp/appleworm-build-cache/clang-module") {
		t.Fatalf("non-Swift command missing writable cache env:\n%s", got)
	}
}

func TestVerifyVMBuildCommandFailsFastOnPreflightErrors(t *testing.T) {
	got := verifyVMBuildCommand("ls -l /tmp/rawctl; file /tmp/rawctl; sudo /usr/sbin/cupsctl --share-printers")

	if !strings.Contains(got, "set -e;") {
		t.Fatalf("build command must fail fast so missing PoC preflights stop before target:\n%s", got)
	}
}

func TestVerifyVMExpandPoCPlaceholderUsesExactShellQuotedGuestPath(t *testing.T) {
	got, err := verifyVMExpandPoCPlaceholder(
		"qlmanage -t {{POC}} && printf '%s' {{POC}}",
		"/tmp/seed archive.webarchive",
	)
	if err != nil {
		t.Fatalf("expand placeholder: %v", err)
	}
	want := "qlmanage -t '/tmp/seed archive.webarchive' && printf '%s' '/tmp/seed archive.webarchive'"
	if got != want {
		t.Fatalf("expanded command=%q want %q", got, want)
	}
}

func TestVerifyVMExpandPoCPlaceholderRejectsMissingPoC(t *testing.T) {
	if _, err := verifyVMExpandPoCPlaceholder("qlmanage -t {{POC}}", ""); err == nil {
		t.Fatalf("placeholder without -poc unexpectedly accepted")
	}
}

func TestVerifyVMExpandGuestPlaceholdersAddsBoundedObserverTrigger(t *testing.T) {
	got, err := verifyVMExpandGuestPlaceholders(
		"{{BOUNDED_OBSERVER_TRIGGER}} --observer 'log stream' --trigger {{POC}}",
		"/tmp/seed archive.webarchive",
		"/tmp/appleworm-bounded-observer-trigger.sh",
	)
	if err != nil {
		t.Fatalf("expand guest placeholders: %v", err)
	}
	want := "/tmp/appleworm-bounded-observer-trigger.sh --observer 'log stream' --trigger '/tmp/seed archive.webarchive'"
	if got != want {
		t.Fatalf("expanded command=%q want %q", got, want)
	}
}

func TestVerifyVMExpandGuestPlaceholdersRejectsMissingBoundedObserverTrigger(t *testing.T) {
	if _, err := verifyVMExpandGuestPlaceholders("{{BOUNDED_OBSERVER_TRIGGER}} --observer 'log stream'", "", ""); err == nil {
		t.Fatalf("bounded observer trigger placeholder without helper upload unexpectedly accepted")
	}
}

func TestVerifyVMExpandPoCPlaceholderPreservesLegacyExplicitCommand(t *testing.T) {
	const command = "clang /tmp/poc.c -o /tmp/poc"
	got, err := verifyVMExpandPoCPlaceholder(command, "")
	if err != nil {
		t.Fatalf("legacy command: %v", err)
	}
	if got != command {
		t.Fatalf("legacy command changed: got %q want %q", got, command)
	}
}

func TestVerifyVMShellCommandsPreflightRejectsMalformedNestedShellWithoutExecution(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	run := `/bin/bash -lc 'printf ok; touch ` + shellQuote(marker)

	err := verifyVMShellCommandsPreflight("", run, "")
	if err == nil {
		t.Fatal("malformed nested shell command unexpectedly passed syntax admission")
	}
	if !strings.Contains(err.Error(), "run command shell syntax") {
		t.Fatalf("error=%q, want run command shell syntax context", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("syntax preflight executed the command; marker stat=%v", statErr)
	}
}

func TestVerifyVMShellCommandsPreflightAcceptsValidBuildRunAndControl(t *testing.T) {
	err := verifyVMShellCommandsPreflight(
		`clang /tmp/poc.c -o /tmp/poc`,
		`/bin/bash -lc 'set -euo pipefail; count=$(/bin/ps -axo comm= | /usr/bin/awk -F/ '\''$NF == "Safari" { n++ } END { print n+0 }'\''); printf "%s\n" "$count"'`,
		`printf '%s\n' CONTROL_COMPLETE=1`,
	)
	if err != nil {
		t.Fatalf("valid verify-vm command set rejected: %v", err)
	}
}

func TestVerifyVMGuestDeveloperToolPreflightRejectsGuestCompilerBuild(t *testing.T) {
	err := verifyVMGuestDeveloperToolPreflight(
		`clang '/tmp/msg_balloon_layout_probe.m' -framework Foundation -o /tmp/msg_balloon_layout_probe`,
		`/tmp/msg_balloon_layout_probe`,
		``,
		false,
	)
	if err == nil {
		t.Fatal("guest clang build unexpectedly passed verify-vm admission")
	}
	for _, want := range []string{"build command uses guest developer tool \"clang\"", "Compile on the host", "chmod +x {{POC}}"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %q: %v", want, err)
		}
	}
}

func TestVerifyVMGuestDeveloperToolPreflightRejectsGuestPythonRun(t *testing.T) {
	err := verifyVMGuestDeveloperToolPreflight(
		``,
		`for n in 512 1024; do /usr/bin/python3 -c 'print("target")'; done`,
		``,
		false,
	)
	if err == nil || !strings.Contains(err.Error(), `run command uses guest developer tool "python3"`) {
		t.Fatalf("guest python run admission err=%v, want python3 rejection", err)
	}
}

func TestVerifyVMGuestDeveloperToolPreflightAllowsUploadedScriptSyntaxCheck(t *testing.T) {
	err := verifyVMGuestDeveloperToolPreflight(
		`/bin/zsh -n '/tmp/orchestrate_trace.sh'`,
		`/bin/zsh '/tmp/orchestrate_trace.sh'`,
		``,
		false,
	)
	if err != nil {
		t.Fatalf("uploaded zsh script admission rejected: %v", err)
	}
}

func TestVerifyVMGuestDeveloperToolPreflightAllowsHostPrebuiltExecutable(t *testing.T) {
	err := verifyVMGuestDeveloperToolPreflight(
		`chmod +x '/tmp/msg_balloon_layout_probe'`,
		`'/tmp/msg_balloon_layout_probe'`,
		``,
		false,
	)
	if err != nil {
		t.Fatalf("host-prebuilt executable admission rejected: %v", err)
	}
}

func TestVerifyVMGuestDeveloperToolPreflightAllowsExplicitTooledBaseOverride(t *testing.T) {
	err := verifyVMGuestDeveloperToolPreflight(
		`swiftc '/tmp/p.swift' -o /tmp/p`,
		`/tmp/p`,
		``,
		true,
	)
	if err != nil {
		t.Fatalf("explicit guest developer-tools override rejected: %v", err)
	}
}

func TestVerifyVMGuestCoreutilsWrapperPreflightRejectsGtimeoutRun(t *testing.T) {
	err := verifyVMGuestCoreutilsWrapperPreflight(
		``,
		`gtimeout 150 qlmanage -p '/tmp/evil.mobileprovision'`,
		``,
	)
	if err == nil {
		t.Fatal("gtimeout-wrapped run unexpectedly passed verify-vm admission")
	}
	for _, want := range []string{`run command wraps the guest command in "gtimeout"`, "stock macOS Tart bases", "verify-vm -timeout"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %q: %v", want, err)
		}
	}
}

func TestVerifyVMGuestCoreutilsWrapperPreflightRejectsTimeoutBuildAndPathPrefixed(t *testing.T) {
	if err := verifyVMGuestCoreutilsWrapperPreflight(`timeout 60 make`, ``, ``); err == nil ||
		!strings.Contains(err.Error(), `build command wraps the guest command in "timeout"`) {
		t.Fatalf("bare timeout build admission err=%v, want timeout rejection", err)
	}
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, ``, `/opt/homebrew/bin/gtimeout 30 qlmanage -p x`); err == nil ||
		!strings.Contains(err.Error(), `control command wraps the guest command in "gtimeout"`) {
		t.Fatalf("path-prefixed gtimeout control admission err=%v, want gtimeout rejection", err)
	}
	// Pipeline command position: a stage after a pipe is still command position.
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, `cat f | gtimeout 5 grep x`, ``); err == nil {
		t.Fatal("piped gtimeout stage unexpectedly passed admission")
	}
}

func TestVerifyVMGuestCoreutilsWrapperPreflightRejectsNewlineSeparatedWrapper(t *testing.T) {
	// The common PoC shape is a multi-line shell script whose stages are
	// NEWLINE-separated, not ;-separated. A coreutils-timeout wrapper on a
	// non-first line is still command position and must be rejected at admission,
	// before a wasted clone+boot. A bare `^` without (?m) only anchors text start,
	// which let this multi-line shape evade the guard (feedback ledger 2026-10-05
	// quicklook-mobileprovision-handler-26a434: the gtimeout reached the guest and
	// died "gtimeout: command not found" after boot, poisoning the lead
	// invalid-command).
	run := "cp /tmp/a /tmp/evil.mobileprovision\ngtimeout 150 qlmanage -p '/tmp/evil.mobileprovision'"
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, run, ``); err == nil ||
		!strings.Contains(err.Error(), `run command wraps the guest command in "gtimeout"`) {
		t.Fatalf("newline-separated gtimeout stage admission err=%v, want gtimeout rejection", err)
	}
	// Carriage-return/newline (\r\n) separated stage is also command position.
	crlf := "setup\r\ntimeout 60 make"
	if err := verifyVMGuestCoreutilsWrapperPreflight(crlf, ``, ``); err == nil ||
		!strings.Contains(err.Error(), `build command wraps the guest command in "timeout"`) {
		t.Fatalf("CRLF-separated timeout stage admission err=%v, want timeout rejection", err)
	}
}

func TestVerifyVMGuestCoreutilsWrapperPreflightAllowsLegitimateCommands(t *testing.T) {
	// A multi-line command that only MENTIONS timeout in prose on a later line is
	// not command position and must still be admitted (the \n fix must not
	// over-match every line that contains the word).
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, "qlmanage -p /tmp/f\necho 'waited until timeout'", ``); err != nil {
		t.Fatalf("multi-line echo mentioning timeout rejected: %v", err)
	}
	// "timeout" mentioned only as prose inside echo is not command position.
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, `echo "ran until timeout expired"; qlmanage -p /tmp/f`, ``); err != nil {
		t.Fatalf("echo mentioning timeout rejected: %v", err)
	}
	// A binary whose basename merely ends in "timeout" is not the coreutils wrapper.
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, `/tmp/mytimeout_probe`, ``); err != nil {
		t.Fatalf("basename ending in timeout rejected: %v", err)
	}
	// A plain victim launch is admitted.
	if err := verifyVMGuestCoreutilsWrapperPreflight(``, `qlmanage -p '/tmp/evil.mobileprovision'`, ``); err != nil {
		t.Fatalf("plain qlmanage run rejected: %v", err)
	}
}

func TestVerifyVMSecondsFlagAcceptsDurationSyntax(t *testing.T) {
	var got verifyVMSecondsFlag
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{raw: "150", want: 150},
		{raw: "150s", want: 150},
		{raw: "2m30s", want: 150},
	} {
		if err := got.Set(tc.raw); err != nil {
			t.Fatalf("Set(%q): %v", tc.raw, err)
		}
		if got.Int() != tc.want {
			t.Fatalf("Set(%q)=%d, want %d", tc.raw, got.Int(), tc.want)
		}
	}
	if err := got.Set("150seconds"); err == nil {
		t.Fatalf("invalid duration syntax unexpectedly accepted")
	}
}

func TestVerifyVMBuildCommandEscapesDottedPlutilEntitlementKey(t *testing.T) {
	got := verifyVMBuildCommand("plutil -insert com.apple.developer.hid.virtual.device -bool YES /tmp/ent.plist && clang /tmp/hid.c -o /tmp/hid")
	want := "plutil -insert 'com\\.apple\\.developer\\.hid\\.virtual\\.device' -bool YES /tmp/ent.plist"
	if !strings.Contains(got, want) {
		t.Fatalf("dotted plutil key was not escaped:\nwant fragment: %s\ngot: %s", want, got)
	}
	if strings.Contains(got, "plutil -insert com.apple.developer.hid.virtual.device") {
		t.Fatalf("unescaped dotted entitlement key survived:\n%s", got)
	}
}

func TestMaybeRestoreGatekeeperInGuestSkipsWhenSIPOff(t *testing.T) {
	res := map[string]any{"sip_enabled": false}
	maybeRestoreGatekeeperInGuest(res, "vm", func(string, int, string) (string, error) {
		t.Fatalf("no guest exec expected when SIP is off")
		return "", nil
	})
	if _, ok := res["spctl_status"]; ok {
		t.Fatalf("spctl should not be queried when SIP is off: %v", res)
	}
}

func TestMaybeRestoreGatekeeperInGuestNoOpWhenAlreadyEnabled(t *testing.T) {
	res := map[string]any{"sip_enabled": true}
	calls := 0
	maybeRestoreGatekeeperInGuest(res, "vm", func(string, int, string) (string, error) {
		calls++
		return "assessments enabled", nil
	})
	if calls != 1 {
		t.Fatalf("expected exactly one spctl status query, got %d", calls)
	}
	if got := res["spctl_status"]; got != "assessments enabled" {
		t.Fatalf("spctl_status=%q, want enabled", got)
	}
	if _, ok := res["gatekeeper_enabled_in_guest"]; ok {
		t.Fatalf("should not set gatekeeper_enabled_in_guest when already enabled: %v", res)
	}
}

func TestMaybeRestoreGatekeeperInGuestRestoresWhenDisabled(t *testing.T) {
	res := map[string]any{"sip_enabled": true}
	calls := []string{}
	maybeRestoreGatekeeperInGuest(res, "vm", func(name string, secs int, cmd string) (string, error) {
		calls = append(calls, fmt.Sprintf("%d:%s", secs, cmd))
		if strings.Contains(cmd, "spctl --status") {
			if len(calls) == 1 {
				return "assessments disabled", nil
			}
			return "assessments enabled", nil
		}
		if strings.Contains(cmd, "spctl --master-enable") {
			return "", nil
		}
		t.Fatalf("unexpected command: %s", cmd)
		return "", nil
	})
	want := []string{"20:spctl --status", "30:sudo spctl --master-enable 2>&1", "20:spctl --status"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("command sequence mismatch: got %v want %v", calls, want)
	}
	if got := res["spctl_status"]; got != "assessments enabled" {
		t.Fatalf("spctl_status=%q, want enabled", got)
	}
	if got := res["gatekeeper_enabled_in_guest"]; got != true {
		t.Fatalf("gatekeeper_enabled_in_guest=%v, want true", got)
	}
}

func TestMaybeRestoreGatekeeperInGuestRecordsError(t *testing.T) {
	res := map[string]any{"sip_enabled": true}
	maybeRestoreGatekeeperInGuest(res, "vm", func(_ string, _ int, cmd string) (string, error) {
		if strings.Contains(cmd, "spctl --status") {
			return "assessments disabled", nil
		}
		return "sudo: no tty present", fmt.Errorf("exit status 1")
	})
	if _, ok := res["gatekeeper_enable_error"]; !ok {
		t.Fatalf("expected gatekeeper_enable_error to be recorded: %v", res)
	}
	if _, ok := res["gatekeeper_enabled_in_guest"]; ok {
		t.Fatalf("should not set gatekeeper_enabled_in_guest on error: %v", res)
	}
}

func TestVerifyVMRunCommandSmokeDefault(t *testing.T) {
	got := verifyVMRunCommand("", true)
	if got != verifyVMSmokeRunCommand {
		t.Fatalf("smoke command=%q, want %q", got, verifyVMSmokeRunCommand)
	}
	if !strings.Contains(got, "verify-vm smoke completed") ||
		!strings.Contains(got, "sudo -k") ||
		!strings.Contains(got, "sudo -n true") ||
		!strings.Contains(got, "verify-vm sudo ready") ||
		!strings.Contains(got, "csrutil status") {
		t.Fatalf("smoke command must emit capability-gate recovery markers: %q", got)
	}
	if got := verifyVMRunCommand("echo custom", true); got != "echo custom" {
		t.Fatalf("explicit smoke run command was overwritten: %q", got)
	}
	if got := verifyVMRunCommand("  echo normal  ", false); got != "echo normal" {
		t.Fatalf("normal run command not trimmed: %q", got)
	}
}

func TestWaitTartIPUsesAbsoluteBootDeadline(t *testing.T) {
	start := time.Unix(1000, 0)
	current := start
	calls := 0
	fakeTart := func(secs int, args ...string) (string, error) {
		calls++
		if secs > 5 {
			t.Fatalf("single tart ip poll used %ds timeout, want <=5s", secs)
		}
		if len(args) != 2 || args[0] != "ip" || args[1] != "vm" {
			t.Fatalf("unexpected tart args: %v", args)
		}
		current = current.Add(time.Duration(secs) * time.Second)
		return "no IP address found", fmt.Errorf("no IP address found")
	}
	sleep := func(d time.Duration) {
		current = current.Add(d)
	}
	probe := waitTartIP("vm", 10*time.Second, fakeTart, sleep, func() time.Time { return current }, nil)
	booted, evidence := probe.Booted, probe.Evidence
	if booted {
		t.Fatal("unexpected boot success")
	}
	if calls == 0 {
		t.Fatal("expected tart ip to be polled")
	}
	if elapsed := current.Sub(start); elapsed > 11*time.Second {
		t.Fatalf("boot poll exceeded absolute deadline: elapsed=%v evidence=%q", elapsed, evidence)
	}
	if !strings.Contains(evidence, "no IP") {
		t.Fatalf("boot timeout evidence missing last tart ip output: %q", evidence)
	}
}

func TestParseTartFleetInventoryCountsRunningJSONAndPlainList(t *testing.T) {
	jsonInv := parseTartFleetInventory(`[
		{"Name":"iogpu-uaf-25f71","State":"running"},
		{"name":"macos-26.5.2-25f84-sipon","state":"stopped"},
		{"Name":"test-registry","State":"running"}
	]`)
	if !reflect.DeepEqual(jsonInv.Running, []string{"iogpu-uaf-25f71", "test-registry"}) {
		t.Fatalf("json running inventory=%v", jsonInv.Running)
	}

	plain := `Source Name Disk Size Accessed State
local iogpu-uaf-25f71 50 33 8 minutes ago running
local macos-26.5.2-25f84-sipon 50 31 3 minutes ago stopped
local test-registry 50 33 7 minutes ago running`
	plainInv := parseTartFleetInventory(plain)
	if !reflect.DeepEqual(plainInv.Running, []string{"iogpu-uaf-25f71", "test-registry"}) {
		t.Fatalf("plain running inventory=%v", plainInv.Running)
	}
}

func TestWaitForTartFleetRunCapacityFailsFastWhenFleetFull(t *testing.T) {
	calls := 0
	fakeTart := func(secs int, args ...string) (string, error) {
		calls++
		if strings.Join(args, " ") != "list --format json" {
			t.Fatalf("unexpected tart call: %v", args)
		}
		return `[{"Name":"iogpu-uaf-25f71","State":"running"},{"Name":"test-registry","State":"running"}]`, nil
	}
	evidence, err := waitForTartFleetRunCapacity(2, 0, fakeTart, nil, nil)
	if err == nil {
		t.Fatal("fleet-full inventory unexpectedly passed")
	}
	if calls != 1 {
		t.Fatalf("fleet-full zero-timeout should check once, calls=%d", calls)
	}
	if !strings.Contains(evidence, "running_vms=2 cap=2") || !strings.Contains(evidence, "iogpu-uaf-25f71") {
		t.Fatalf("fleet-full evidence missing structured detail: %q", evidence)
	}
}

func TestWaitForTartFleetRunCapacityWaitsUntilSlotFree(t *testing.T) {
	calls := 0
	now := time.Unix(2000, 0)
	fakeTart := func(secs int, args ...string) (string, error) {
		calls++
		if calls == 1 {
			return `[{"Name":"a","State":"running"},{"Name":"b","State":"running"}]`, nil
		}
		return `[{"Name":"a","State":"running"},{"Name":"b","State":"stopped"}]`, nil
	}
	evidence, err := waitForTartFleetRunCapacity(2, 5*time.Second, fakeTart, func(d time.Duration) {
		now = now.Add(d)
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("slot did not recover: %v evidence=%q", err, evidence)
	}
	if calls != 2 {
		t.Fatalf("expected one retry after full fleet, calls=%d", calls)
	}
	if !strings.Contains(evidence, "slots available") || !strings.Contains(evidence, "running_vms=1") {
		t.Fatalf("available evidence missing structured detail: %q", evidence)
	}
}

func TestVerifyVMSelectedBasePreflightRejectsHostDrift(t *testing.T) {
	err := verifyVMBaseHostPreflight(testLabResources(), "macos-26.5-25f71-sipon", "on", false, doctorHostOS{
		Version: "26.5.2",
		Build:   "25F84",
	})
	if err == nil {
		t.Fatal("selected stale Tart base passed host-exact preflight")
	}
	if !strings.Contains(err.Error(), "!= target 26.5.2/25F84") {
		t.Fatalf("error missing host mismatch detail: %v", err)
	}
}

func TestVerifyVMAdmissionRunsBeforeFeedbackAction(t *testing.T) {
	var events []string
	actionID, err := verifyVMAdmitAndRecordAction(
		func() error {
			events = append(events, "preflight")
			return fmt.Errorf("unregistered explicit base")
		},
		func() (string, error) {
			events = append(events, "feedback")
			return "unexpected", nil
		},
	)
	if err == nil || !strings.Contains(err.Error(), "unregistered explicit base") {
		t.Fatalf("admission error=%v, want unregistered explicit base", err)
	}
	if actionID != "" {
		t.Fatalf("actionID=%q, want empty when admission fails", actionID)
	}
	if want := []string{"preflight"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("events=%v, want %v", events, want)
	}

	events = nil
	actionID, err = verifyVMAdmitAndRecordAction(
		func() error {
			events = append(events, "preflight")
			return nil
		},
		func() (string, error) {
			events = append(events, "feedback")
			return "recorded", nil
		},
	)
	if err != nil || actionID != "recorded" {
		t.Fatalf("admitted actionID=%q err=%v, want recorded/nil", actionID, err)
	}
	if want := []string{"preflight", "feedback"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("events=%v, want %v", events, want)
	}
}

func TestVerifyVMRunSlotAdmissionPrecedesFeedbackAction(t *testing.T) {
	var events []string
	actionID, unlock, err := verifyVMRunSlotAdmitAndRecordAction(
		func() (func(), error) {
			events = append(events, "run-slot")
			return nil, fmt.Errorf("run-slot contention")
		},
		func() (string, error) { events = append(events, "feedback"); return "unexpected", nil },
	)
	if err == nil || !strings.Contains(err.Error(), "run-slot contention") {
		t.Fatalf("run-slot error=%v, want contention", err)
	}
	if actionID != "" || unlock != nil {
		t.Fatalf("failed admission returned actionID=%q unlock=%v", actionID, unlock != nil)
	}
	if want := []string{"run-slot"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("events=%v, want %v", events, want)
	}

	events = nil
	unlocked := false
	actionID, unlock, err = verifyVMRunSlotAdmitAndRecordAction(
		func() (func(), error) { events = append(events, "run-slot"); return func() { unlocked = true }, nil },
		func() (string, error) { events = append(events, "feedback"); return "recorded", nil },
	)
	if err != nil || actionID != "recorded" || unlock == nil {
		t.Fatalf("admitted actionID=%q unlock=%v err=%v", actionID, unlock != nil, err)
	}
	if want := []string{"run-slot", "feedback"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("events=%v, want %v", events, want)
	}
	unlock()
	if !unlocked {
		t.Fatal("admitted run-slot unlock was not returned")
	}
}

func TestVerifyVMPoCPreflightRequiresReadableRegularFile(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "poc.c")
	if err := os.WriteFile(regular, []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := verifyVMPoCPreflight(""); err != nil {
		t.Fatalf("empty optional PoC rejected: %v", err)
	}
	if data, err := verifyVMPoCPreflight(regular); err != nil {
		t.Fatalf("regular PoC rejected: %v", err)
	} else if !strings.Contains(string(data), "int main") {
		t.Fatalf("regular PoC bytes not retained: %q", data)
	}
	if _, err := verifyVMPoCPreflight(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory error=%v, want regular-file rejection", err)
	}
	if _, err := verifyVMPoCPreflight(filepath.Join(dir, "missing.c")); err == nil || !strings.Contains(err.Error(), "stat poc") {
		t.Fatalf("missing-file error=%v, want stat rejection", err)
	}
}

func TestVerifyVMExplicitBaseOverrideIsManualOnly(t *testing.T) {
	for _, key := range []string{
		"APPLEWORM_AUTONOMOUS",
		"APPLEWORM_RUN_AUTONOMOUS",
		"APPLEWORM_RUN_AUTONOMOUS_LOCKED",
		"APPLEWORM_HUNTER_AUTONOMOUS",
		"APPLEWORM_OVERSEER_AUTONOMOUS",
	} {
		t.Setenv(key, "")
	}
	host := doctorHostOS{Version: "26.5.2", Build: "25F84"}
	err := verifyVMBaseHostPreflight(testLabResources(), "macos-26.5-25f71-sipon", "", true, host)
	if err == nil {
		t.Fatal("explicit stale Tart base passed without manual override")
	}

	t.Setenv(verifyVMHostMismatchOverrideEnv, "1")
	if err := verifyVMBaseHostPreflight(testLabResources(), "macos-26.5-25f71-sipon", "", true, host); err != nil {
		t.Fatalf("manual explicit-base override rejected outside autonomous context: %v", err)
	}

	t.Setenv("APPLEWORM_RUN_AUTONOMOUS_LOCKED", "1")
	err = verifyVMBaseHostPreflight(testLabResources(), "macos-26.5-25f71-sipon", "", true, host)
	if err == nil {
		t.Fatal("autonomous context bypassed host-exact explicit-base guard")
	}
}

func TestVerifyVMExplicitProtectedCVEVictimAllowsDeclaredHistoricalBuild(t *testing.T) {
	host := doctorHostOS{Version: "26.5.2", Build: "25F84"}
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})
	if err := verifyVMBaseHostPreflight(lab, "iogpu-uaf-25f71", "off", true, host); err != nil {
		t.Fatalf("typed historical CVE victim rejected: %v", err)
	}
	want := verifyVMExpectedGuestOS(lab, "iogpu-uaf-25f71", true, host)
	if want.Version != "26.5" || want.Build != "25F71" {
		t.Fatalf("expected guest=%+v, want declared historical build", want)
	}
	if err := verifyVMGuestMatchesExpected(doctorHostOS{Version: "26.5", Build: "25F71"}, want); err != nil {
		t.Fatalf("declared historical guest rejected: %v", err)
	}
	if err := verifyVMGuestMatchesExpected(host, want); err == nil {
		t.Fatal("current-host guest passed for declared historical CVE victim")
	}
}

func TestVerifyVMSelectedSIPOffFallbackUsesDeclaredGuestBuild(t *testing.T) {
	host := doctorHostOS{Version: "26.5.2", Build: "25F84"}
	lab := currentHostLabResources()
	lab.Tart.SIPOffFallbackBase = "iogpu-uaf-25f71"
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})
	if err := verifyVMBaseHostPreflight(lab, "iogpu-uaf-25f71", "off", false, host); err != nil {
		t.Fatalf("selected SIP-off fallback rejected: %v", err)
	}
	want := verifyVMExpectedGuestOS(lab, "iogpu-uaf-25f71", false, host)
	if want.Version != "26.5" || want.Build != "25F71" {
		t.Fatalf("expected guest=%+v, want fallback declared build", want)
	}
	if err := verifyVMGuestMatchesExpected(doctorHostOS{Version: "26.5", Build: "25F71"}, want); err != nil {
		t.Fatalf("fallback guest build rejected: %v", err)
	}
	if err := verifyVMGuestMatchesExpected(host, want); err == nil {
		t.Fatal("current-host guest passed for selected historical SIP-off fallback")
	}
}

func TestVerifyVMProtectedCVEVictimRequiresFreshSmokeBeforePayload(t *testing.T) {
	now := time.Now()
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})

	isolateDoctorFeedback(t)
	if blocker := verifyVMCVEVictimReadinessBlocker(lab, "iogpu-uaf-25f71", true, false, now); !strings.Contains(blocker, "no verify-vm smoke observation") {
		t.Fatalf("payload admission did not require historical-base smoke: %q", blocker)
	}
	if blocker := verifyVMCVEVictimReadinessBlocker(lab, "iogpu-uaf-25f71", true, true, now); blocker != "" {
		t.Fatalf("smoke bootstrap must remain admissible, got %q", blocker)
	}

	writeDoctorFeedbackRows(t, doctorSmokeRecord("iogpu-uaf-25f71", "completed_no_crash", now.Unix()))
	if blocker := verifyVMCVEVictimReadinessBlocker(lab, "iogpu-uaf-25f71", true, false, now); blocker != "" {
		t.Fatalf("fresh successful smoke did not admit historical payload: %q", blocker)
	}
}

func TestVerifyVMProtectedCVEVictimLatestFailedSmokeBlocksPayload(t *testing.T) {
	now := time.Now()
	lab := currentHostLabResources()
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, "iogpu-uaf-25f71")
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: "iogpu-uaf-25f71", MacOSVersion: "26.5", Build: "25F71",
		SIP: "off", Role: "cve-victim", Status: "protected",
	})

	writeDoctorFeedbackRows(t,
		doctorSmokeRecord("iogpu-uaf-25f71", "completed_no_crash", now.Add(-5*time.Minute).Unix()),
		doctorSmokeRecord("iogpu-uaf-25f71", "error", now.Unix()),
	)
	blocker := verifyVMCVEVictimReadinessBlocker(lab, "iogpu-uaf-25f71", true, false, now)
	if !strings.Contains(blocker, "latest verify-vm smoke outcome=error") {
		t.Fatalf("latest failed smoke did not block historical payload: %q", blocker)
	}
}

func TestVerifyVMHistoricalSmokeRequiresResourceDeltaOrDistinctRepairMethod(t *testing.T) {
	now := time.Now()
	lab := currentHostLabResources()
	base := "appleworm-vm-25e253-sipon"
	lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, base)
	lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
		Name: base, MacOSVersion: "26.4.1", Build: "25E253",
		SIP: "on", Role: "cve-victim", Status: "protected",
	})
	failed := doctorSmokeRecord(base, "error", now.Add(-time.Minute).Unix())
	failed.FailureClass = "transient-infra"
	if blocker := verifyVMHistoricalSmokeRetryBlocker(lab, base, true, true, "", []learning.FeedbackRecord{failed}); !strings.Contains(blocker, "requires resource_delta=true or a distinct -repair-method") {
		t.Fatalf("identical failed smoke was re-admitted: %q", blocker)
	}
	if blocker := verifyVMHistoricalSmokeRetryBlocker(lab, base, true, true, "guest-agent-reprovision", []learning.FeedbackRecord{failed}); blocker != "" {
		t.Fatalf("distinct repair method was blocked: %q", blocker)
	}
	priorMethod := failed
	priorMethod.Input = "repair_method=guest-agent-reprovision"
	if blocker := verifyVMHistoricalSmokeRetryBlocker(lab, base, true, true, "guest-agent-reprovision", []learning.FeedbackRecord{priorMethod}); !strings.Contains(blocker, "already failed") {
		t.Fatalf("repeated repair method was re-admitted: %q", blocker)
	}
	delta := learning.FeedbackRecord{Unix: now.Unix(), Kind: "observation", Lead: "verify-vm:" + base, ResourceDelta: true}
	if blocker := verifyVMHistoricalSmokeRetryBlocker(lab, base, true, true, "", []learning.FeedbackRecord{failed, delta}); blocker != "" {
		t.Fatalf("new resource delta did not reopen smoke: %q", blocker)
	}
	if blocker := verifyVMHistoricalSmokeRetryBlocker(lab, base, true, false, "", []learning.FeedbackRecord{failed}); blocker != "" {
		t.Fatalf("payload admission was changed by smoke retry gate: %q", blocker)
	}
}

func TestVerifyVMExplicitHistoricalBaseRequiresTypedProtectedRole(t *testing.T) {
	host := doctorHostOS{Version: "26.5.2", Build: "25F84"}
	for _, tc := range []struct {
		name      string
		role      string
		status    string
		protected bool
	}{
		{name: "untyped", status: "protected", protected: true},
		{name: "wrong-role", role: "verify-sipoff", status: "protected", protected: true},
		{name: "unprotected-list", role: "cve-victim", status: "protected"},
		{name: "unprotected-status", role: "cve-victim", status: "managed", protected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := currentHostLabResources()
			base := "historical-" + tc.name
			if tc.protected {
				lab.Tart.ProtectedBases = append(lab.Tart.ProtectedBases, base)
			}
			lab.Tart.Bases = append(lab.Tart.Bases, labresources.Base{
				Name: base, MacOSVersion: "26.5", Build: "25F71", SIP: "off",
				Role: tc.role, Status: tc.status,
			})
			if err := verifyVMBaseHostPreflight(lab, base, "off", true, host); err == nil {
				t.Fatal("historical base passed without typed protected cve-victim contract")
			}
		})
	}
}

func TestVerifyVMGuestProbeMustMatchHost(t *testing.T) {
	host := doctorHostOS{Version: "26.5.2", Build: "25F84"}
	guest := parseVerifyVMGuestOSProbe("System Integrity Protection status: enabled.\n26.5.2\n25F84\n")
	if guest.Version != host.Version || guest.Build != host.Build {
		t.Fatalf("guest parse=%+v, want %+v", guest, host)
	}
	if err := verifyVMGuestMatchesHost(guest, host); err != nil {
		t.Fatalf("matching guest rejected: %v", err)
	}
	staleGuest := parseVerifyVMGuestOSProbe("ProductVersion:\t26.5\nBuildVersion:\t25F71\n")
	err := verifyVMGuestMatchesHost(staleGuest, host)
	if err == nil || !strings.Contains(err.Error(), "guest=26.5/25F71 host=26.5.2/25F84") {
		t.Fatalf("stale guest mismatch not rejected with detail: %v", err)
	}
}

func TestVerifyVMGuestAquaProof(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		err  error
		ok   bool
	}{
		{"root console", "APPLEWORM_GUI_OWNER=root\nAPPLEWORM_GUI_UID=0\nAPPLEWORM_GUI_DOMAIN=ok\n", nil, false},
		{"missing domain", "APPLEWORM_GUI_OWNER=admin\nAPPLEWORM_GUI_UID=501\nAPPLEWORM_GUI_DOMAIN=missing\n", nil, false},
		{"valid session", "APPLEWORM_GUI_OWNER=admin\nAPPLEWORM_GUI_UID=501\nAPPLEWORM_GUI_DOMAIN=ok\n", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof, ok := verifyVMGuestAquaProof(func(string) (string, error) { return tc.out, tc.err })
			if ok != tc.ok || !strings.Contains(proof, "APPLEWORM_GUI_OWNER=") {
				t.Fatalf("proof=%q ok=%v, want ok=%v", proof, ok, tc.ok)
			}
		})
	}
}

func TestVerifyVMGuestSIPStateMatchesSelectedMode(t *testing.T) {
	if err := verifyVMGuestSIPState("on", true); err != nil {
		t.Fatalf("SIP-on guest rejected: %v", err)
	}
	if err := verifyVMGuestSIPState("off", false); err != nil {
		t.Fatalf("SIP-off guest rejected: %v", err)
	}
	if err := verifyVMGuestSIPState("on", false); err == nil || !strings.Contains(err.Error(), "SIP-on base") {
		t.Fatalf("SIP-on mismatch not rejected with detail: %v", err)
	}
	if err := verifyVMGuestSIPState("off", true); err == nil || !strings.Contains(err.Error(), "SIP-off base") {
		t.Fatalf("SIP-off mismatch not rejected with detail: %v", err)
	}
}

func TestResolveVerifyVMBaseSelectorAcceptsMatchingRedundantSelector(t *testing.T) {
	base, explicit, wantSIP, err := resolveVerifyVMBaseSelector(
		"macos-current-sipon", false, true, "macos-current-sipoff", "macos-current-sipon",
	)
	if err != nil {
		t.Fatalf("matching configured selector rejected: %v", err)
	}
	if base != "macos-current-sipon" || explicit || wantSIP != "on" {
		t.Fatalf("selection=(%q,%v,%q), want configured SIP-on selection", base, explicit, wantSIP)
	}
}

func TestResolveVerifyVMBaseSelectorRejectsConflictingRedundantSelector(t *testing.T) {
	_, _, _, err := resolveVerifyVMBaseSelector(
		"historical-sipon", false, true, "macos-current-sipoff", "macos-current-sipon",
	)
	if err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("conflicting selector error=%v, want conflict rejection", err)
	}
}

func TestWaitVerifyVMGuestEnvironmentWaitsForAtomicProof(t *testing.T) {
	responses := []string{
		"",
		"System Integrity Protection status: enabled.\n",
		"System Integrity Protection status: enabled.\n26.5.2\n",
		"System Integrity Protection status: enabled.\n26.5.2\n25F84\n",
	}
	probes := 0
	now := time.Unix(0, 0)
	got, ready := waitVerifyVMGuestEnvironment(
		func() string {
			got := responses[probes]
			probes++
			return got
		},
		time.Minute,
		func(time.Duration) { now = now.Add(20 * time.Second) },
		func() time.Time { return now },
	)
	if !ready {
		t.Fatalf("delayed complete Guest Agent proof was not admitted: %q", got)
	}
	if probes != 4 {
		t.Fatalf("probe count=%d, want 4", probes)
	}
	if guest := parseVerifyVMGuestOSProbe(got); guest.Version != "26.5.2" || guest.Build != "25F84" {
		t.Fatalf("atomic proof parsed as %+v from %q", guest, got)
	}
}

func TestWaitVerifyVMGuestEnvironmentRejectsPartialProofAtDeadline(t *testing.T) {
	now := time.Unix(0, 0)
	got, ready := waitVerifyVMGuestEnvironment(
		func() string {
			return "System Integrity Protection status: enabled.\n"
		},
		time.Minute,
		func(time.Duration) { now = now.Add(30 * time.Second) },
		func() time.Time { return now },
	)
	if ready {
		t.Fatalf("partial SIP-only proof was admitted: %q", got)
	}
}

func TestWaitVerifyVMGuestEnvironmentPreservesImmediateCompleteProof(t *testing.T) {
	now := time.Unix(0, 0)
	probes := 0
	got, ready := waitVerifyVMGuestEnvironment(
		func() string {
			probes++
			return "System Integrity Protection status: disabled.\n26.5.2\n25F84\n"
		},
		time.Minute,
		func(time.Duration) { t.Fatal("complete proof unexpectedly slept") },
		func() time.Time { return now },
	)
	if !ready || probes != 1 {
		t.Fatalf("immediate complete proof ready=%v probes=%d output=%q", ready, probes, got)
	}
}

func TestVerifyVMGuestEnvironmentTimeoutEnv(t *testing.T) {
	t.Setenv(verifyVMGuestEnvironmentTimeoutEnv, "")
	if got := verifyVMGuestEnvironmentTimeout(); got != 6*time.Minute {
		t.Fatalf("default environment timeout=%s, want 6m", got)
	}
	t.Setenv(verifyVMGuestEnvironmentTimeoutEnv, "4m")
	if got := verifyVMGuestEnvironmentTimeout(); got != 4*time.Minute {
		t.Fatalf("env environment timeout=%s, want 4m", got)
	}
	t.Setenv(verifyVMGuestEnvironmentTimeoutEnv, "30s")
	if got := verifyVMGuestEnvironmentTimeout(); got != 6*time.Minute {
		t.Fatalf("too-short environment timeout=%s, want default 6m", got)
	}
}

func TestVerifyVMGuestEnvironmentFailureEvidenceIncludesLastProbe(t *testing.T) {
	got := verifyVMGuestEnvironmentFailureEvidence(3*time.Minute, "is the Tart Guest Agent running?\n")
	if !strings.Contains(got, "guest environment proof incomplete after 3m0s") || !strings.Contains(got, "Tart Guest Agent running") {
		t.Fatalf("failure evidence lost timeout or terminal probe: %q", got)
	}
	if empty := verifyVMGuestEnvironmentFailureEvidence(3*time.Minute, ""); empty != "guest environment proof incomplete after 3m0s" {
		t.Fatalf("empty probe changed legacy evidence: %q", empty)
	}
}

func TestVerifyVMGuestEnvironmentProbePreservesExecError(t *testing.T) {
	if got := verifyVMGuestEnvironmentProbe("guest stderr\n", errors.New("exit status 1")); !strings.Contains(got, "guest stderr") || !strings.Contains(got, "exit status 1") {
		t.Fatalf("combined probe lost detail: %q", got)
	}
	if got := verifyVMGuestEnvironmentProbe("", errors.New("exit status 1")); got != "exit status 1" {
		t.Fatalf("empty-output probe lost exec error: %q", got)
	}
	if got := verifyVMGuestEnvironmentProbe("complete\n", nil); got != "complete\n" {
		t.Fatalf("successful probe changed: %q", got)
	}
}

func TestVerifyVMSmokeFeedbackRecordsHealthyControl(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	actionID, err := recordVerifyVMAction("macos-26.5.2-25f84-sipon", "", verifyVMSmokeRunCommand, true)
	if err != nil {
		t.Fatalf("recordVerifyVMAction: %v", err)
	}
	recordVerifyVMFeedback("macos-26.5.2-25f84-sipon", "", verifyVMSmokeRunCommand, map[string]any{
		"vm":                 "appleworm-vm-smoke",
		"status":             "completed_no_crash",
		"run_output":         "verify-vm smoke completed\nSystem Integrity Protection status: enabled.",
		"sip_enabled":        true,
		"feedback_action_id": actionID,
	})

	records := learning.FeedbackRecords(10)
	if len(records) != 2 {
		t.Fatalf("expected paired action/observation, got %d records: %+v", len(records), records)
	}
	obs := records[1]
	if obs.FailureClass != "none" || obs.NextAction != "continue mutation" {
		t.Fatalf("smoke feedback not healthy: %+v", obs)
	}
	if !records[0].Smoke || !obs.Smoke || !obs.SIPEnabled {
		t.Fatalf("smoke feedback missing structured fields: action=%+v observation=%+v", records[0], obs)
	}
	if !strings.Contains(obs.OracleResult, "verify-vm status=completed_no_crash") || !strings.Contains(obs.OracleResult, "SIP enabled control") {
		t.Fatalf("smoke feedback missing recovery markers: %q", obs.OracleResult)
	}
}

func TestVerifyVMTargetTriggeredNoCrashRecordsMutationContinuation(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	actionID, err := recordVerifyVMAction("macos-27.0.1-26a434-sipon", "work/leads/smb/poc.zip", "/tmp/smb-poc --trigger", false)
	if err != nil {
		t.Fatalf("recordVerifyVMAction: %v", err)
	}
	recordVerifyVMFeedback("macos-27.0.1-26a434-sipon", "work/leads/smb/poc.zip", "/tmp/smb-poc --trigger", map[string]any{
		"vm":                  "appleworm-vm-smb",
		"status":              "completed_no_crash",
		"target_trigger_sent": true,
		"run_output":          "WHOAMI_REQUESTED=true\n",
		"run_output_path":     "work/leads/smb/evidence/verify-vm-run.txt",
		"sip_enabled":         true,
		"guest_build":         "26A434",
		"feedback_action_id":  actionID,
	})

	records := learning.FeedbackRecords(10)
	if len(records) != 2 {
		t.Fatalf("expected paired action/observation, got %d records: %+v", len(records), records)
	}
	obs := records[1]
	if obs.ID != actionID {
		t.Fatalf("observation id=%q, want paired action id %q", obs.ID, actionID)
	}
	if obs.Outcome != "parsed" || obs.FailureClass != "none" || obs.NextAction != "modify" {
		t.Fatalf("target-triggered no-crash observation shape=%q/%q/%q, want parsed/none/modify: %+v", obs.Outcome, obs.FailureClass, obs.NextAction, obs)
	}
	if obs.PreTarget || !obs.PreTargetBlockedSet || obs.PreTargetBlocked {
		t.Fatalf("target-triggered run must explicitly clear pre-target blocker state: %+v", obs)
	}
	if obs.Artifact != "work/leads/smb/evidence/verify-vm-run.txt" {
		t.Fatalf("artifact=%q, want run output artifact", obs.Artifact)
	}
	if !strings.Contains(obs.OracleResult, "target_trigger_sent=true") || !strings.Contains(obs.MemoryWrite, "target-triggered no-crash") {
		t.Fatalf("observation missing target-triggered continuation markers: %+v", obs)
	}
}

func TestLockVerifyVMRuntimeAcquiresAndReleases(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", root)

	unlock, err := lockVerifyVMRuntime(false, 5*time.Second, func(int, ...string) (string, error) { return "[]", nil })
	if err != nil {
		t.Fatalf("lock acquire failed: %v", err)
	}

	// A second acquire should time out because the lock is held.
	done := make(chan struct{})
	go func() {
		_, err := lockVerifyVMRuntime(false, 250*time.Millisecond, func(int, ...string) (string, error) { return "[]", nil })
		if err == nil {
			t.Errorf("second acquire should have timed out")
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("second acquire did not return")
	}

	unlock()

	// After release, a new acquire should succeed.
	unlock2, err := lockVerifyVMRuntime(false, 5*time.Second, func(int, ...string) (string, error) { return "[]", nil })
	if err != nil {
		t.Fatalf("re-acquire failed after release: %v", err)
	}
	unlock2()
}

func TestLockVerifyVMRuntimeReclaimsDeadOwner(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", root)
	lockPath := filepath.Join(root, "appleworm-tart-runtime.lock.d")
	if err := os.MkdirAll(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockPath, "owner.pid"), []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	unlock, err := lockVerifyVMRuntime(false, 2*time.Second, func(int, ...string) (string, error) { return "[]", nil })
	if err != nil {
		t.Fatalf("runtime lock did not reclaim dead owner: %v", err)
	}
	defer unlock()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("runtime lock waited on dead owner instead of reclaiming it: %s", elapsed)
	}
}

func TestStopRunningAPPLEWORMVMsStopsAPPLEWORMVMs(t *testing.T) {
	var calls [][]string
	stopped := map[string]bool{}
	fakeTart := func(_ int, args ...string) (string, error) {
		calls = append(calls, args)
		if len(args) >= 2 && args[0] == "list" && args[1] == "--format" {
			var rows []map[string]any
			for _, name := range []string{"appleworm-vm-123", "other-vm"} {
				if !stopped[name] {
					rows = append(rows, map[string]any{"Name": name, "State": "running"})
				}
			}
			b, _ := json.Marshal(rows)
			return string(b), nil
		}
		if len(args) >= 2 && args[0] == "stop" {
			stopped[args[1]] = true
			return "stopped", nil
		}
		return "", nil
	}

	ev := stopRunningAPPLEWORMVMs(fakeTart)
	if !strings.Contains(ev, "stopped appleworm-vm-123") {
		t.Fatalf("expected evidence to mention stopped appleworm-vm-123, got %q", ev)
	}
	if strings.Contains(ev, "other-vm") {
		t.Fatalf("non-appleworm VM should not be stopped, got %q", ev)
	}

	var sawList, sawStop bool
	for _, c := range calls {
		if len(c) >= 2 && c[0] == "list" && c[1] == "--format" {
			sawList = true
		}
		if len(c) >= 2 && c[0] == "stop" && c[1] == "appleworm-vm-123" {
			sawStop = true
		}
	}
	if !sawList {
		t.Fatal("expected tart list call")
	}
	if !sawStop {
		t.Fatal("expected tart stop appleworm-vm-123 call")
	}
}

func TestVerifyVMPoCReferencePreflightRejectsRelativePoCPathBeforeBoot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		build   string
		run     string
		control string
		label   string
		ref     string
	}{
		{
			name:  "build chmod relative",
			build: `chmod +x ./interleaved_groom_probe.sh`,
			run:   `/tmp/interleaved_groom_probe.sh`,
			label: "build",
			ref:   "./interleaved_groom_probe.sh",
		},
		{
			name:  "run relative script",
			build: `chmod +x /tmp/protected_sizeclass_probe.zsh`,
			run:   `/bin/zsh ./protected_sizeclass_probe.zsh`,
			label: "run",
			ref:   "./protected_sizeclass_probe.zsh",
		},
		{
			name:    "control bare basename",
			build:   `chmod +x /tmp/cross_uid_same_victim_probe.zsh`,
			run:     `/tmp/cross_uid_same_victim_probe.zsh`,
			control: `/bin/zsh cross_uid_same_victim_probe.zsh`,
			label:   "control",
			ref:     "cross_uid_same_victim_probe.zsh",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guest := "/tmp/" + filepath.Base(tc.ref)
			err := verifyVMPoCReferencePreflight(guest, tc.build, tc.run, tc.control)
			if err == nil {
				t.Fatalf("unstaged PoC reference %q passed admission; a clone+boot would be burned", tc.ref)
			}
			for _, want := range []string{tc.label + " command references the uploaded PoC", tc.ref, guest, "{{POC}}"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error missing %q: %v", want, err)
				}
			}
		})
	}
}

func TestVerifyVMPoCReferencePreflightAcceptsStagedAndPlaceholderExpandedCommands(t *testing.T) {
	guest := "/tmp/protected_sizeclass_probe.zsh"
	for _, tc := range []struct {
		name    string
		guest   string
		build   string
		run     string
		control string
	}{
		{
			name:  "expanded placeholder",
			guest: guest,
			build: `chmod +x ` + guest,
			run:   `/bin/zsh ` + guest,
		},
		{
			name:    "quoted staged path with control and redirect",
			guest:   guest,
			build:   `chmod +x '` + guest + `'`,
			run:     `/bin/zsh '` + guest + `' > /tmp/protected_sizeclass_probe.zsh.out`,
			control: `printf '%s\n' CONTROL_COMPLETE=1`,
		},
		{
			name:  "command creates the relative copy it later runs",
			guest: guest,
			build: `cp ` + guest + ` ./protected_sizeclass_probe.zsh && chmod +x ./protected_sizeclass_probe.zsh`,
			run:   `/bin/zsh ./protected_sizeclass_probe.zsh`,
		},
		{
			name:  "no poc uploaded",
			guest: "",
			run:   `/bin/zsh ./whatever.zsh`,
		},
		{
			name:  "unrelated basename",
			guest: guest,
			build: `chmod +x ` + guest,
			run:   `/bin/zsh ` + guest + ` ./other_probe.zsh`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyVMPoCReferencePreflight(tc.guest, tc.build, tc.run, tc.control); err != nil {
				t.Fatalf("valid verify-vm PoC command set rejected: %v", err)
			}
		})
	}
}

// --- guest developer-tool admission: uploaded payload + base-scoped opt-in ---
//
// Observed failure (feedback ledger 2026-08-27/28): three verify-vm runs booted a
// full clone and returned xcode-select "No developer tools were found" with
// TARGET_TRIGGER_SENT=0 — dlprobe10.sh and guest_payload.sh passed the
// command-string guard because the python3 dependency lived in the uploaded
// script, and the smbfs xsym run set APPLEWORM_VERIFY_VM_ALLOW_GUEST_DEVELOPER_TOOLS=1
// on a managed runtime base after the guard had already rejected it twice.

func verifyVMToolTestLab() labresources.Resources {
	return labresources.Resources{
		Tart: labresources.Tart{
			SIPOffBase: "macos-27.0-26a5421a-sipoff",
			SIPOnBase:  "macos-27.0-26a5421a-sipon",
			Bases: []labresources.Base{
				{Name: "macos-27.0-26a5421a-sipoff", Role: "verify-sipoff", Status: "protected"},
				{Name: "macos-27.0-26a5421a-sipon", Role: "sip-dependent-verify", Status: "protected"},
				{Name: "operator-tooled-oneoff", Role: "cve-victim", Status: "protected"},
			},
		},
	}
}

func TestVerifyVMGuestDeveloperToolsOptInIgnoredForManagedRuntimeBase(t *testing.T) {
	t.Setenv(verifyVMGuestDeveloperToolsOverrideEnv, "1")
	lab := verifyVMToolTestLab()
	for _, base := range []string{"macos-27.0-26a5421a-sipoff", "macos-27.0-26a5421a-sipon"} {
		if verifyVMGuestDeveloperToolsAllowed(lab, base) {
			t.Fatalf("caller opt-in lifted the guard on managed runtime base %q", base)
		}
	}
}

func TestVerifyVMGuestDeveloperToolsOptInHonouredForUnmanagedBase(t *testing.T) {
	t.Setenv(verifyVMGuestDeveloperToolsOverrideEnv, "1")
	if !verifyVMGuestDeveloperToolsAllowed(verifyVMToolTestLab(), "operator-tooled-oneoff") {
		t.Fatal("opt-in rejected for an unmanaged one-off base; tooled operator VMs must stay usable")
	}
	if verifyVMGuestDeveloperToolsAllowed(verifyVMToolTestLab(), "") {
		t.Fatal("opt-in honoured for an empty base name")
	}
}

func TestVerifyVMGuestDeveloperToolsOptInRequiresEnv(t *testing.T) {
	t.Setenv(verifyVMGuestDeveloperToolsOverrideEnv, "")
	if verifyVMGuestDeveloperToolsAllowed(verifyVMToolTestLab(), "operator-tooled-oneoff") {
		t.Fatal("guard lifted without the opt-in env")
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightRejectsPythonShebang(t *testing.T) {
	poc := []byte("#!/usr/bin/env python3\nimport socket\n")
	err := verifyVMGuestDeveloperToolPoCPreflight("evidence/xsym_smb2_server.py", poc, false)
	if err == nil {
		t.Fatal("python3-shebang payload passed verify-vm admission")
	}
	for _, want := range []string{`guest developer tool "python3"`, "shebang", "compile it on the host"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %q: %v", want, err)
		}
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightRejectsToolInScriptBody(t *testing.T) {
	poc := []byte("#!/bin/zsh\nset -e\n/usr/bin/mkdir -p /tmp/lane\n/usr/bin/python3 \"$SRV\" >/tmp/out 2>&1 &\n")
	err := verifyVMGuestDeveloperToolPoCPreflight("tmp/dlprobe10.sh", poc, false)
	if err == nil {
		t.Fatal("zsh payload shelling out to guest python3 passed verify-vm admission")
	}
	for _, want := range []string{`guest developer tool "python3"`, "line 4"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %q: %v", want, err)
		}
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightRejectsToolInTarGzScript(t *testing.T) {
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	payload := []byte("#!/bin/zsh\nset -e\npython3 -c 'print(1)'\n")
	if err := tarWriter.WriteHeader(&tar.Header{Name: "bundle/run_guest.zsh", Mode: 0o755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	err := verifyVMGuestDeveloperToolPoCPreflight("bundle.tar.gz", archive.Bytes(), false)
	if err == nil || !strings.Contains(err.Error(), `guest developer tool "python3"`) || !strings.Contains(err.Error(), "bundle/run_guest.zsh") {
		t.Fatalf("nested guest python dependency passed verify-vm admission: %v", err)
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightRejectsToolInPlainTarScript(t *testing.T) {
	var archive bytes.Buffer
	tarWriter := tar.NewWriter(&archive)
	payload := []byte("#!/bin/zsh\nset -e\n/usr/bin/clang -O0 probe.c -o probe\n")
	if err := tarWriter.WriteHeader(&tar.Header{Name: "bundle/build.sh", Mode: 0o755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	err := verifyVMGuestDeveloperToolPoCPreflight("bundle.tar", archive.Bytes(), false)
	if err == nil || !strings.Contains(err.Error(), `guest developer tool "clang"`) || !strings.Contains(err.Error(), "bundle/build.sh") {
		t.Fatalf("nested guest clang dependency in plain tar passed verify-vm admission: %v", err)
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightAllowsStockShellPayload(t *testing.T) {
	// Opposite edge: a stock-tools payload that only MENTIONS tool names in a
	// comment, a string, and a filename must still be admitted.
	poc := []byte("#!/bin/zsh\n" +
		"# make sure the share is mounted before the trigger\n" +
		"/sbin/mount_smbfs //guest@127.0.0.1/share /tmp/mnt\n" +
		"print -r -- \"please make it short\"\n" +
		"/usr/bin/readlink /tmp/mnt/link > /tmp/python3.out\n")
	if err := verifyVMGuestDeveloperToolPoCPreflight("tmp/xsym_lane.sh", poc, false); err != nil {
		t.Fatalf("stock-shell payload rejected: %v", err)
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightSkipsNonScriptPayloads(t *testing.T) {
	// A malformed INPUT file is never executed, so it must never be scanned.
	for name, data := range map[string][]byte{
		"text-input":   []byte("make\nclang\npython3\n"),
		"binary-input": append([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x00}, []byte("python3")...),
		"empty":        nil,
	} {
		if err := verifyVMGuestDeveloperToolPoCPreflight(name, data, false); err != nil {
			t.Fatalf("%s payload rejected: %v", name, err)
		}
	}
}

func TestVerifyVMGuestDeveloperToolPoCPreflightRespectsAllow(t *testing.T) {
	poc := []byte("#!/usr/bin/env python3\nprint(1)\n")
	if err := verifyVMGuestDeveloperToolPoCPreflight("p.py", poc, true); err != nil {
		t.Fatalf("allowed tooled base still rejected the payload: %v", err)
	}
}

func TestVerifyVMSmokeCustomRunConflict(t *testing.T) {
	if msg := verifyVMSmokeCustomRunConflict("/bin/launchctl print system/com.apple.screensharing", true); msg == "" {
		t.Fatal("-smoke with custom -run must be rejected")
	}
	if msg := verifyVMSmokeCustomRunConflict("", true); msg != "" {
		t.Fatalf("built-in smoke rejected: %s", msg)
	}
	if msg := verifyVMSmokeCustomRunConflict("  ", true); msg != "" {
		t.Fatalf("whitespace -run with -smoke should use built-in: %s", msg)
	}
	if msg := verifyVMSmokeCustomRunConflict("echo probe", false); msg != "" {
		t.Fatalf("plain custom run rejected: %s", msg)
	}
}

func TestVerifyVMRunSlotWaiterMarkerLifecycle(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_TART_LOCK_ROOT", root)
	marker := filepath.Join(root, "appleworm-verify-vm-waiters", fmt.Sprintf("%d.waiting", os.Getpid()))

	// Uncontended acquisition never leaves a waiter marker.
	unlock, err := lockVerifyVMRunSlot(1, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("uncontended acquisition left a waiter marker")
	}

	// While queued the marker exists; it is removed when the wait times out.
	done := make(chan error, 1)
	go func() { _, e := lockVerifyVMRunSlot(1, 600*time.Millisecond); done <- e }()
	time.Sleep(350 * time.Millisecond)
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("queued verify-vm did not advertise a waiter marker: %v", statErr)
	}
	if e := <-done; e == nil {
		t.Fatal("contended acquisition unexpectedly succeeded")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("waiter marker survived a timed-out wait")
	}
	unlock()
}

func TestVerifyVMDiagnosticIsJetsam(t *testing.T) {
	if !verifyVMDiagnosticIsJetsam("work/verify-vm-evidence/avhs-vm-1_JetsamEvent-2026-12-17-180739.ips") {
		t.Fatal("jetsam diagnostic not recognised")
	}
	for _, p := range []string{"", "<nil>", "work/verify-vm-evidence/avhs-vm-1_launchd-2026.ips"} {
		if verifyVMDiagnosticIsJetsam(p) {
			t.Fatalf("%q misclassified as jetsam", p)
		}
	}
}
