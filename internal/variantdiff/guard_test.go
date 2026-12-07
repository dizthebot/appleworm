package variantdiff

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The package-global guard must not gate or kill anything during tests: the
// pre-existing fingerprint tests exercise the real runIPSWCommand with a fake
// ipsw and must not depend on live system memory or SIGKILL child processes.
func init() {
	ipswG = newIPSWGuard(ipswGuardConfig{MaxConcurrent: 4, MinFreeKB: 0, MaxRSSKB: 0, MaxOutput: 1 << 20})
}

// Bounded output: a runaway `ipsw` can emit hundreds of MB of symbol text;
// CombinedOutput would buffer all of it on the Go heap (a second leak).
func TestCapWriterTruncatesAtLimit(t *testing.T) {
	w := &capWriter{limit: 10}
	n, err := w.Write([]byte("0123456789ABCDEF"))
	if err != nil || n != 16 {
		t.Fatalf("Write must consume all input (no short write), got n=%d err=%v", n, err)
	}
	if got := w.String(); got != "0123456789" {
		t.Fatalf("capped output = %q, want first 10 bytes", got)
	}
	if !w.truncated {
		t.Fatal("truncated flag must be set once the limit is exceeded")
	}
}

func TestCapWriterUnderLimitDoesNotTruncate(t *testing.T) {
	w := &capWriter{limit: 10}
	w.Write([]byte("abc"))
	if w.truncated || w.String() != "abc" {
		t.Fatalf("under-limit write mishandled: out=%q trunc=%v", w.String(), w.truncated)
	}
}

// ipsw is memory-bound; only N may run at once.
func TestGuardSemaphoreLimitsConcurrency(t *testing.T) {
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 2})
	if err := g.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := g.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := g.acquire(ctx); err == nil {
		t.Fatal("third acquire must block while both slots are held")
	}
	g.release()
	if err := g.acquire(context.Background()); err != nil {
		t.Fatalf("acquire after release must succeed: %v", err)
	}
}

// Preflight: do not launch a new ipsw into an already memory-tight system.
func TestGuardPreflightBlocksUntilFreeRAM(t *testing.T) {
	free := int64(1 << 20) // 1 GB in KB
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1, MinFreeKB: 8 << 20, PollEvery: 5 * time.Millisecond})
	g.freeKB = func() int64 { return free }

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := g.acquire(ctx); err == nil {
		t.Fatal("acquire must block while free RAM < min")
	}

	free = 16 << 20 // raise above min
	if err := g.acquire(context.Background()); err != nil {
		t.Fatalf("acquire must proceed once free RAM >= min: %v", err)
	}
}

// A child whose RSS exceeds the cap is SIGKILLed (kills the 49 GB runaway).
func TestGuardKillsRunawayChild(t *testing.T) {
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1, MaxRSSKB: 1000, PollEvery: 5 * time.Millisecond})
	g.rssKB = func(pid int) int64 { return 99999 } // always over cap

	start := time.Now()
	_, err := g.run(context.Background(), exec.Command("sleep", "30"))
	if err == nil || !strings.Contains(err.Error(), "RSS") {
		t.Fatalf("expected an RSS-cap kill error, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("runaway child was not killed promptly")
	}
}

// Normal child runs to completion, output flows through the bounded writer.
func TestGuardRunReturnsOutput(t *testing.T) {
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1, MaxOutput: 1 << 20})
	out, err := g.run(context.Background(), exec.Command("echo", "hello-guard"))
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(out, "hello-guard") {
		t.Fatalf("output not captured: %q", out)
	}
}

// Truncated output must be an ERROR, never (text, nil). Callers treat a nil error as a
// complete collection, so a silent cap hit turns a partial string/symbol census into a
// false "absent from the old build" claim.
func TestGuardRunFailsClosedOnTruncatedOutput(t *testing.T) {
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1, MaxOutput: 8})
	out, err := g.run(context.Background(), exec.Command("echo", "this-output-is-longer-than-the-cap"))
	if err == nil {
		t.Fatalf("truncated output returned a nil error, so a partial result parses as complete: %q", out)
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("error does not name truncation: %v", err)
	}
	// Opposite edge: output that fits the cap stays a clean success.
	g2 := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1, MaxOutput: 1 << 20})
	if out, err := g2.run(context.Background(), exec.Command("echo", "fits")); err != nil || !strings.Contains(out, "fits") {
		t.Fatalf("uncapped run regressed: out=%q err=%v", out, err)
	}
}

// Hard timer: even with context.Background() and no caller deadline, the guard
// must cap wall time and reap the process group. This is the regression test for
// the 27.2 beta diff hang where cmd.Wait blocked >1h despite a 30s context.
func TestGuardHardTimerKillsLongRunningChild(t *testing.T) {
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1})
	g.hardMaxRuntime_ = 150 * time.Millisecond
	start := time.Now()
	_, err := g.run(context.Background(), exec.Command("sleep", "30"))
	if err == nil {
		t.Fatal("expected hard-timer kill error, got nil")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("hard timer did not reap the child promptly")
	}
}

// Context cancellation must still work and not be masked by the hard timer.
func TestGuardContextCancelStillWorks(t *testing.T) {
	g := newIPSWGuard(ipswGuardConfig{MaxConcurrent: 1})
	g.hardMaxRuntime_ = 30 * time.Second // ensure hard timer does not fire first
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := g.run(ctx, exec.Command("sleep", "30"))
	if err == nil {
		t.Fatal("expected context-cancel kill error, got nil")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("context cancellation did not reap the child promptly")
	}
}
