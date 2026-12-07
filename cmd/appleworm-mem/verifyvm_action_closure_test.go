package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Root cause this file guards, measured on source=99eade41:
// `appleworm-mem verify-vm` records a feedback ACTION, then some termination paths exited
// with a bare emit()/os.Exit() and never wrote the paired OBSERVATION. The evidence
// string "verify-vm runtime VM lock contention" appeared in logs/ but 0 times in
// data/learning/feedback.jsonl, and 78 of 1069 verify-vm actions had to be closed by
// the doctor watchdog ~45 min later with an invented transient-infra/retry-later row.
// Those synthetic rows were the #1 recurring error signature in the loop.

// verifyVMArmMarker is the comment that pins the point after which the feedback action
// exists in the ledger. Everything below it must terminate through finish().
const verifyVMArmMarker = "// ARM POINT."

func verifyVMSourceAfterArmPoint(t *testing.T) (string, int) {
	t.Helper()
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	text := string(src)
	arm := strings.Index(text, verifyVMArmMarker)
	if arm < 0 {
		t.Fatalf("arm-point marker %q missing from verifyvm.go; the action-closure contract lost its anchor", verifyVMArmMarker)
	}
	end := strings.Index(text[arm:], "\nfunc ")
	if end < 0 {
		t.Fatalf("could not find end of cmdVerifyVM after arm point")
	}
	armLine := strings.Count(text[:arm], "\n") + 1
	return text[arm : arm+end], armLine
}

// FAILURE REPRO (structural): fails against the pre-fix source, where the runtime-VM-lock
// contention branch ended in `emit(); os.Exit(1)` after the action was already armed.
func TestVerifyVMHasNoUnpairedExitAfterActionArm(t *testing.T) {
	body, armLine := verifyVMSourceAfterArmPoint(t)
	bareExit := regexp.MustCompile(`(?m)^\s*os\.Exit\(`)
	if locs := bareExit.FindAllStringIndex(body, -1); len(locs) > 0 {
		var lines []string
		for _, loc := range locs {
			lines = append(lines, "verifyvm.go:"+strconv.Itoa(armLine+strings.Count(body[:loc[0]], "\n")))
		}
		t.Fatalf("verify-vm has %d bare os.Exit call(s) after the feedback action arm point at verifyvm.go:%d (%s); "+
			"every post-arm exit must go through finish() or the action is orphaned and the doctor watchdog "+
			"invents a transient-infra observation 45+ minutes later",
			len(locs), armLine, strings.Join(lines, ", "))
	}
}

// OPPOSITE EDGE: the guard must not be vacuous. finish() must actually still be the
// terminal path in that region, otherwise "no os.Exit" would pass on dead code.
func TestVerifyVMStillTerminatesThroughFinishAfterArm(t *testing.T) {
	body, _ := verifyVMSourceAfterArmPoint(t)
	if n := strings.Count(body, "finish("); n < 5 {
		t.Fatalf("expected the post-arm region to terminate through finish() on every branch, found only %d call(s); "+
			"the no-bare-os.Exit guard would be vacuous", n)
	}
	if !strings.Contains(body, "finish(0)") {
		t.Fatalf("post-arm region no longer has a success finish(0); success runs would not write an observation")
	}
}

// FAILURE REPRO: an asynchronous SIGTERM (the hunter kills the verifier's process group
// on timeout/stall) previously produced no observation at all.
func TestVerifyVMSignalCloserWritesPairedObservationOnSIGTERM(t *testing.T) {
	res := map[string]any{}
	fired := make(chan int, 4)
	stop := installVerifyVMSignalCloser(res, func(code int) { fired <- code })
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to self: %v", err)
	}
	select {
	case code := <-fired:
		if code != 1 {
			t.Fatalf("signal closer finished with code %d, want 1", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("signal closer never called finish; the feedback action would be orphaned for the watchdog")
	}
	if res["terminated_by_signal"] == nil {
		t.Fatalf("observation is not stamped with the terminating signal: %v", res)
	}
	if got := res["failure_subtype"]; got != "harness-signal" {
		t.Fatalf("failure_subtype = %v, want harness-signal so the queue does not read a kill as a target result", got)
	}
	if got := res["status"]; got != "run_error" {
		t.Fatalf("status = %v, want run_error", got)
	}
	if res["pre_target"] != true {
		t.Fatalf("a kill before the trigger must be pre_target so it is not counted as a target attempt: %v", res)
	}
}

// OPPOSITE EDGE: a kill AFTER the target trigger was sent is not pre-target, and must not
// be laundered into the pre-target bucket where it would be excluded from target accounting.
func TestVerifyVMSignalTerminationKeepsPostTriggerKillAsTargetAttempt(t *testing.T) {
	res := map[string]any{"target_trigger_sent": true, "status": "crashed"}
	verifyVMSignalTermination(res, "terminated")
	if res["pre_target"] == true {
		t.Fatalf("post-trigger kill must not be marked pre_target: %v", res)
	}
	if got := res["status"]; got != "crashed" {
		t.Fatalf("signal stamping overwrote a real status: got %v, want crashed", got)
	}
}

// OPPOSITE EDGE: stopping the closer on the normal path must not leave the goroutine
// wedged or fire a spurious second observation.
func TestVerifyVMSignalCloserStopIsQuietAndRepeatable(t *testing.T) {
	res := map[string]any{}
	fired := make(chan int, 4)
	stop := installVerifyVMSignalCloser(res, func(code int) { fired <- code })
	stop()
	select {
	case code := <-fired:
		t.Fatalf("stopped signal closer still finished with code %d", code)
	case <-time.After(200 * time.Millisecond):
	}
	if res["terminated_by_signal"] != nil {
		t.Fatalf("stopped closer stamped a signal termination: %v", res)
	}
}

// The ledger must get exactly one observation per action even when the signal closer and
// the main flow race.
func TestOnceFinisherEmitsExactlyOneObservationUnderRace(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	finish := onceFinisher(func(int) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); finish(1) }()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("onceFinisher fired %d times, want exactly 1 (duplicate observations corrupt the pairing ledger)", calls)
	}
}

// OPPOSITE EDGE: onceFinisher must actually run the work once, not swallow it.
func TestOnceFinisherRunsTheTerminalPathAtLeastOnce(t *testing.T) {
	got := -1
	finish := onceFinisher(func(code int) { got = code })
	finish(7)
	if got != 7 {
		t.Fatalf("onceFinisher never ran the terminal path: got %d, want 7", got)
	}
}
