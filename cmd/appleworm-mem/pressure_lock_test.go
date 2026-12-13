package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPressureLockTimeoutReportsExclusiveHolder(t *testing.T) {
	t.Setenv(pressureLockDeadlineEnv, "0.1")
	path := filepath.Join(t.TempDir(), "pressure.lock")
	release, err := acquirePressureLock(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), fmt.Sprintf("pid=%d", os.Getpid())) {
		t.Fatalf("exclusive holder identity absent: %q", data)
	}
	_, err = acquirePressureLock(path, false)
	if !errors.Is(err, errPressureLockTimeout) || !strings.Contains(err.Error(), fmt.Sprintf("pid=%d", os.Getpid())) {
		t.Fatalf("timeout lacks live holder identity: %v", err)
	}
	release()
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("released holder metadata retained: %q", data)
	}
	next, err := acquirePressureLock(path, false)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	next()
}

func TestDiffComputeDoesNotHoldPressureLockButWriteDoes(t *testing.T) {
	if mode := commandPressureMode([]string{"diff"}); mode != pressureNone {
		t.Fatalf("diff compute holds pressure lock: %v", mode)
	}
	root := t.TempDir()
	t.Setenv("APPLEWORM_LEARNING_DIR", root)
	// The write section must still exclude a concurrent shared writer.
	path := filepath.Join(root, "appleworm-mem-pressure.lock")
	release, err := acquirePressureLock(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	t.Setenv(pressureLockDeadlineEnv, "0.1")
	_, err = acquirePressureLock(path, false)
	if !errors.Is(err, errPressureLockTimeout) {
		t.Fatalf("shared write entered diff write section: %v", err)
	}
}

func TestPressureLockTimesOutWhenHolderStuck(t *testing.T) {
	t.Setenv(pressureLockDeadlineEnv, "0.3")
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	releaseHolder, err := acquirePressureLock(lockPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseHolder()

	start := time.Now()
	release, err := acquirePressureLock(lockPath, false)
	if err == nil {
		release()
		t.Fatal("acquire entered while a stuck exclusive holder held the lock")
	}
	if !errors.Is(err, errPressureLockTimeout) {
		t.Fatalf("want errPressureLockTimeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("acquire blocked %v; bounded deadline was not enforced", elapsed)
	}
}

func TestPressureLockSucceedsUncontendedUnderShortDeadline(t *testing.T) {
	t.Setenv(pressureLockDeadlineEnv, "0.3")
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	release, err := acquirePressureLock(lockPath, true)
	if err != nil {
		t.Fatalf("uncontended acquire failed under short deadline: %v", err)
	}
	release()
}

func TestPressureLockSerializesDiffAgainstMemoryWrites(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	releaseDiff, err := acquirePressureLock(lockPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseDiff()

	entered := make(chan struct{})
	done := make(chan struct{})
	go func() {
		releaseWrite, err := acquirePressureLock(lockPath, false)
		if err == nil {
			close(entered)
			releaseWrite()
		}
		close(done)
	}()

	select {
	case <-entered:
		t.Fatal("memory write entered while diff held the exclusive pressure lock")
	case <-time.After(100 * time.Millisecond):
	}

	releaseDiff()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("memory write did not resume after diff released the pressure lock")
	}
	<-done
}

func TestPressureLockAllowsConcurrentMemoryWrites(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	releaseFirst, err := acquirePressureLock(lockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseFirst()

	entered := make(chan struct{})
	go func() {
		releaseSecond, err := acquirePressureLock(lockPath, false)
		if err == nil {
			close(entered)
			releaseSecond()
		}
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("shared pressure lock serialized independent memory writes")
	}
}

func TestCommandPressureModeScopesOnlyWrites(t *testing.T) {
	if got := commandPressureMode([]string{"diff"}); got != pressureNone {
		t.Fatalf("diff compute mode=%v want none", got)
	}
	for _, command := range []string{"learn", "intervene", "observe", "doctor", "recall", "coverage", "release-prefix", "lease", "release", "release-worker"} {
		if got := commandPressureMode([]string{command}); got != pressureNone {
			t.Fatalf("%s mode=%v want none", command, got)
		}
	}
	for _, args := range [][]string{
		{"feedback", "action"},
		{"feedback", "observation"},
		{"feedback", "issue"},
		{"feedback", "summary", "-n", "5"},
		{"feedback", "issues", "-n", "5"},
		{"feedback", "ingest-logs", "-dry-run"},
		{"feedback", "ingest-logs", "-health-probe"},
	} {
		if got := commandPressureMode(args); got != pressureNone {
			t.Fatalf("%v mode=%v want none", args, got)
		}
	}
	for _, args := range [][]string{{"feedback", "ingest-logs"}} {
		if got := commandPressureMode(args); got != pressureShared {
			t.Fatalf("%v mode=%v want shared", args, got)
		}
	}
}

func TestReleasePrefixStartupDoesNotWaitForDiffPressureLock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	releaseDiff, err := acquirePressureLock(lockPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseDiff()
	if mode := commandPressureMode([]string{"release-prefix", "-prefix", "yield:"}); mode != pressureNone {
		t.Fatalf("startup release-prefix waits for diff pressure lock: mode=%v", mode)
	}
	if mode := commandPressureMode([]string{"observe", "-lead", "yield:test"}); mode != pressureNone {
		t.Fatalf("observe waits for diff pressure lock: mode=%v", mode)
	}
}

func TestObserveDoesNotWaitForDiffPressureLock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	releaseDiff, err := acquirePressureLock(lockPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseDiff()
	for _, args := range [][]string{
		{"observe"},
		{"observe", "-lead", "yield:test"},
		{"observe", "-outcome", "killed-fp"},
		{"observe", "-lead", "x", "-outcome", "killed-fp"},
		{"learn", "-surface", "test"},
		{"intervene", "-tier", "loop"},
	} {
		if mode := commandPressureMode(args); mode != pressureNone {
			t.Fatalf("%v waits for diff pressure lock: mode=%v", args, mode)
		}
		releaseObserve, err := acquireCommandPressureLock(args)
		if err != nil {
			t.Fatalf("%v pressure lock failed: %v", args, err)
		}
		releaseObserve()
	}
}

func TestCoordinationWritesDoNotWaitForDiffPressureLock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "pressure.lock")
	releaseDiff, err := acquirePressureLock(lockPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseDiff()
	for _, args := range [][]string{
		{"lease", "-key", "yield:test"},
		{"release", "-key", "yield:test"},
		{"release-worker", "-worker", "cycle-test"},
		{"renew-worker", "-worker", "cycle-test"},
		{"feedback", "action", "-id", "a"},
		{"feedback", "observation", "-id", "a"},
		{"feedback", "issue", "-source", "pipeline"},
	} {
		if mode := commandPressureMode(args); mode != pressureNone {
			t.Fatalf("%v waits for diff pressure lock: mode=%v", args, mode)
		}
		releaseCoord, err := acquireCommandPressureLock(args)
		if err != nil {
			t.Fatalf("%v pressure lock failed: %v", args, err)
		}
		releaseCoord()
	}
}
