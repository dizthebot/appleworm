package pocrunner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/config"
)

func TestDiffReportsFindsNewCrash(t *testing.T) {
	before := []string{"a.ips", "b.ips"}
	after := []string{"a.ips", "b.ips", "com.apple.DriverKit-AppleUSBFTDI-2026.ips"}
	got := diffReports(before, after)
	if len(got) != 1 || got[0] != "com.apple.DriverKit-AppleUSBFTDI-2026.ips" {
		t.Fatalf("expected the one new crash, got %v", got)
	}
	if len(diffReports(after, after)) != 0 {
		t.Fatalf("no new crash should yield empty diff")
	}
}

func TestReportMatchesExpectedFunction(t *testing.T) {
	ips := "Thread 0 Crashed:\n0  USBSerialDriverKit IOUserUSBSerial_IVars::rxComplete + 0x4798"
	if !reportMatches(ips, "rxComplete") {
		t.Fatalf("should match the expected crashing function")
	}
	if reportMatches("some unrelated WindowServer crash", "rxComplete") {
		t.Fatalf("must not match an unrelated crash")
	}
	if !reportMatches("any non-empty report", "") {
		t.Fatalf("empty expectation should match any non-empty report")
	}
	if reportMatches("", "rxComplete") {
		t.Fatalf("empty report must not match")
	}
}

func TestParseOneMinLoad(t *testing.T) {
	cases := map[string]float64{
		"12:00  up 3 days,  load averages: 2.51 3.10 3.40":         2.51,
		"10:00:00 up 1:23, 1 user, load average: 0.75, 1.20, 1.10": 0.75,
		"no load here":                     0,
		"load averages: 45.07 36.55 33.25": 45.07,
	}
	for in, want := range cases {
		if got := parseOneMinLoad(in); got != want {
			t.Errorf("parseOneMinLoad(%q)=%v want %v", in, got, want)
		}
	}
}

func TestIsLocalTarget(t *testing.T) {
	for _, h := range []string{"localhost", "127.0.0.1", "::1", "LocalHost", " 127.0.0.1 "} {
		if !isLocalTarget(h) {
			t.Errorf("expected %q local", h)
		}
	}
	for _, h := range []string{"192.0.2.10", "example.com", ""} {
		if isLocalTarget(h) {
			t.Errorf("expected %q NOT local", h)
		}
	}
}

func TestBannedHeadlessSurface(t *testing.T) {
	if got := bannedHeadlessSurface("qlmanage -p file", nil); got != "qlmanage" {
		t.Errorf("expected qlmanage banned, got %q", got)
	}
	if got := bannedHeadlessSurface("open foo.png", nil); got != "open-render" {
		t.Errorf("expected open-render banned, got %q", got)
	}
	if got := bannedHeadlessSurface("./harness poc.bin", nil); got != "" {
		t.Errorf("expected CPU harness allowed, got %q", got)
	}
}

func TestLocalRunnerNoOpTrigger(t *testing.T) {
	loadCeiling := 9999.0
	cfg := config.VerificationConfig{
		Enabled:             true,
		TargetHost:          "127.0.0.1",
		ScratchDir:          t.TempDir(),
		HuntLogPath:         filepath.Join(t.TempDir(), "hunt_events.jsonl"),
		LoadCeilingOverride: &loadCeiling,
	}
	runner := NewLocalRunner(cfg)
	run := PocRun{
		Trigger:    "true",
		ScratchDir: cfg.ScratchDir,
	}
	res, err := runner.Execute(context.Background(), run)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if res.TimedOut {
		t.Errorf("no-op trigger should not time out")
	}
	if res.Crashed {
		t.Errorf("no-op trigger should not crash")
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		t.Errorf("no-op trigger should exit 0, got %v", res.ExitCode)
	}
}

func TestLocalRunnerExitZeroReported(t *testing.T) {
	loadCeiling := 9999.0
	cfg := config.VerificationConfig{
		Enabled:             true,
		TargetHost:          "127.0.0.1",
		ScratchDir:          t.TempDir(),
		HuntLogPath:         filepath.Join(t.TempDir(), "hunt_events.jsonl"),
		LoadCeilingOverride: &loadCeiling,
	}
	runner := NewLocalRunner(cfg)
	run := PocRun{
		Trigger:    "echo hello",
		ScratchDir: cfg.ScratchDir,
	}
	res, err := runner.Execute(context.Background(), run)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if res.TimedOut {
		t.Errorf("echo trigger should not time out")
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		t.Errorf("echo trigger should exit 0, got %v", res.ExitCode)
	}
	if !strings.Contains(res.RawLog, "hello") {
		t.Errorf("echo output missing from raw log: %q", res.RawLog)
	}
}

func TestLocalRunnerTimeoutReportsTimedOut(t *testing.T) {
	loadCeiling := 9999.0
	cfg := config.VerificationConfig{
		Enabled:             true,
		TargetHost:          "127.0.0.1",
		ScratchDir:          t.TempDir(),
		HuntLogPath:         filepath.Join(t.TempDir(), "hunt_events.jsonl"),
		LoadCeilingOverride: &loadCeiling,
	}
	runner := NewLocalRunner(cfg)
	run := PocRun{
		Trigger:           "sleep 10",
		ScratchDir:        cfg.ScratchDir,
		WaitSeconds:       1,
		TriggerCapSeconds: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := runner.Execute(ctx, run)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !res.TimedOut {
		t.Errorf("sleep trigger should time out")
	}
	if res.ExitCode == nil || *res.ExitCode != 137 {
		t.Errorf("sleep trigger should be killed (exit 137), got %v", res.ExitCode)
	}
	if res.Signal != nil {
		t.Errorf("timeout kill should not be classified as a memory-safety signal, got %v", *res.Signal)
	}
}

func TestSIPGateRejectsWhenSIPOff(t *testing.T) {
	off := false
	cfg := config.VerificationConfig{
		Enabled:          true,
		TargetHost:       "127.0.0.1",
		ScratchDir:       t.TempDir(),
		SIPCheckOverride: &off,
		HuntLogPath:      filepath.Join(t.TempDir(), "hunt_events.jsonl"),
	}
	runner := NewLocalRunner(cfg)
	run := PocRun{
		Trigger:     "true",
		ScratchDir:  cfg.ScratchDir,
		SIPRequired: true,
	}
	res, err := runner.Execute(context.Background(), run)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if res.Gate0Status != "HOLD_SIP_OFF" {
		t.Errorf("expected HOLD_SIP_OFF, got %q", res.Gate0Status)
	}
}

func TestVictimGateFlagsAPPLEWORMHarness(t *testing.T) {
	res := &PocResult{
		Crashed:      true,
		ArtifactText: `"procName" : "com.appleworm.harness"`,
	}
	event := PostExecuteEvent{Event: Event{Type: EventPostExecute}, Result: res}
	if err := VictimProcGate(event); err != nil {
		t.Fatalf("VictimProcGate error: %v", err)
	}
	if res.Gate0Status != "HOLD_SELF_INFLECTED" {
		t.Errorf("expected HOLD_SELF_INFLECTED, got %q", res.Gate0Status)
	}
}
