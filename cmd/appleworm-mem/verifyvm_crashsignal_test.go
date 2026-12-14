package main

import "testing"

func TestCrashSignalRCWordBoundary(t *testing.T) {
	if got := crashSignal("PID 1 bsd_rc=136"); got != "" {
		t.Fatalf("bsd_rc=136 must not be a crash signal, got %q", got)
	}
	if got := crashSignal("x\nrc=136\n"); got != "SIGFPE" {
		t.Fatalf("rc=136 line must map to SIGFPE, got %q", got)
	}
	if got := crashSignal("rc=1360"); got != "" {
		t.Fatalf("rc=1360 must not match, got %q", got)
	}
}
