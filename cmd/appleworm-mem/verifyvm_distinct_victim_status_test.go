package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func TestVerifyVMCrashIPSRejectsJetsamDiagnostic(t *testing.T) {
	rep := ips.Parse(`{"bug_type":"298","timestamp":"2026-09-26 22:00:51.00 -0700"}
{"processes":[{"name":"victim"}],"memoryStatus":{"pageSize":16384}}`)
	if verifyVMCrashIPS(rep) {
		t.Fatalf("Jetsam diagnostic admitted as crash: %+v", rep)
	}
	status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{IPSFound: verifyVMCrashIPS(rep), IPSPostTrigger: true})
	if status == "crashed" || verdict == "crash-distinct-victim-ips" {
		t.Fatalf("Jetsam diagnostic produced crash status=%q verdict=%q", status, verdict)
	}
}

func TestVerifyVMCrashIPSAdmitsFaultingVictim(t *testing.T) {
	rep := ips.Report{Proc: "QuickLookSatellite", FaultingFn: "decode", ExceptionType: "EXC_BAD_ACCESS"}
	if !verifyVMCrashIPS(rep) {
		t.Fatal("real faulting victim was rejected")
	}
	rep.ExceptionType = ""
	if verifyVMCrashIPS(rep) {
		t.Fatal("report without crash exception was admitted")
	}
}

// ExcUserFault diagnostics retain crash-shaped fields even when no process died.
// Admission must use the producer's simulation flag, never a process-name denylist.
func TestVerifyVMCrashIPSSimulationMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, header, body string
		want               bool
	}{
		{"numeric header flag", `,"is_simulated":1`, "", false},
		{"boolean header flag", `,"is_simulated":true`, "", false},
		{"numeric body flag", "", `,"is_simulated":1`, false},
		{"boolean body flag", "", `,"is_simulated":true`, false},
		{"header flag survives body zero", `,"is_simulated":1`, `,"is_simulated":0`, false},
		{"missing flag remains a real crash", "", "", true},
		{"numeric zero remains a real crash", `,"is_simulated":0`, "", true},
		{"boolean false remains a real crash", "", `,"is_simulated":false`, true},
		{"nested metadata is not report metadata", "", `,"extra":{"is_simulated":1}`, true},
		{"quoted metadata is not report metadata", "", `,"note":"is_simulated:1"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"bug_type":"309"%s}
{"procName":"AppleVictim","exception":{"type":"EXC_CRASH","signal":"SIGABRT"},"faultingThread":0,"threads":[{"frames":[{"symbol":"os_fault_with_payload"}]}]%s}`, tc.header, tc.body)
			rep := ips.Parse(raw)
			if got := verifyVMCrashIPS(rep); got != tc.want {
				t.Fatalf("crash admission=%v want %v; report=%+v", got, tc.want, rep)
			}
			if !tc.want {
				status, _ := verifyVMTerminalStatus(verifyVMCrashInputs{IPSFound: verifyVMCrashIPS(rep), IPSPostTrigger: true, Verdict: rep.Verdict})
				if status != "" {
					t.Fatalf("simulated diagnostic created terminal crash status %q", status)
				}
			}
		})
	}
}

func TestVerifyVMControlCrashIPSPreservesConservativeDifferential(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      bool
	}{
		{"real matching control without frames", `{"procName":"AppleVictim","exception":{"type":"EXC_CRASH"}}`, true},
		{"simulated matching control without frames", `{"procName":"AppleVictim","is_simulated":1,"exception":{"type":"EXC_CRASH"}}`, false},
		{"unrelated control", `{"procName":"OtherVictim","exception":{"type":"EXC_CRASH"}}`, false},
		{"missing victim", `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := verifyVMControlCrashIPS(ips.Parse(tc.raw), "AppleVictim"); got != tc.want {
				t.Fatalf("control crash=%v want %v", got, tc.want)
			}
		})
	}
}

// A distinct-victim crash is the ONLY userspace shape Gate 0 accepts, and it is exactly the shape
// whose harness exits clean. Before the post-trigger-.ips admission, verify-vm required the
// harness's own crash signal, so a fresh SIP-on QuickLookSatellite .ips with a non-zero FAR was
// reported as `completed_no_crash` and the Gate-0 artifact was discarded
// (work/overseer-source-requests/2026-08-28-verify-vm-fresh-ips-status-mismatch.md).
func TestVerifyVMTerminalStatusAdmitsPostTriggerDistinctVictimIPS(t *testing.T) {
	status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{
		CrashSignal:    "", // distinct victim faulted; the PoC harness itself exited 0
		IPSFound:       true,
		IPSPostTrigger: true,
		Verdict:        "controlled-write-candidate",
	})
	if status != "crashed" {
		t.Fatalf("post-trigger distinct-victim .ips must be crashed, got %q", status)
	}
	if verdict != "controlled-write-candidate" {
		t.Fatalf("parsed verdict must survive, got %q", verdict)
	}
}

func TestVerifyVMTerminalStatusDistinctVictimWithoutParsedVerdict(t *testing.T) {
	status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{
		IPSFound: true, IPSPostTrigger: true, Verdict: "no-far",
	})
	if status != "crashed" || verdict != "crash-distinct-victim-ips" {
		t.Fatalf("got status=%q verdict=%q", status, verdict)
	}
}

// OPPOSITE EDGE / MUST-STILL-FAIL. Widening admission must not admit an .ips that predates the
// trigger, or one whose provenance is unknown. Both stay `completed_no_crash`.
func TestVerifyVMTerminalStatusRejectsUncorroboratedIPS(t *testing.T) {
	cases := []struct {
		name string
		in   verifyVMCrashInputs
	}{
		{"pre-existing .ips adopted from the find window", verifyVMCrashInputs{IPSFound: true, IPSPostTrigger: false, Verdict: "controlled-write-candidate"}},
		{"baseline probe failed so provenance is unobservable", verifyVMCrashInputs{IPSFound: true, IPSPostTrigger: false}},
		{"no artifact at all", verifyVMCrashInputs{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, _ := verifyVMTerminalStatus(tc.in); status != "" {
				t.Fatalf("uncorroborated evidence must fall through to completed_no_crash, got %q", status)
			}
		})
	}
}

// Every downgrade that guarded the crash-signal path must guard the post-trigger .ips path
// identically, or the widened admission becomes a new false-positive class.
func TestVerifyVMTerminalStatusDowngradesApplyToDistinctVictimPath(t *testing.T) {
	cases := []struct {
		name        string
		in          verifyVMCrashInputs
		wantStatus  string
		wantVerdict string
	}{
		{
			"self-harness crash crosses no boundary",
			verifyVMCrashInputs{IPSFound: true, IPSPostTrigger: true, SelfHarness: true, Verdict: "controlled-write-candidate"},
			"crashed_unverified", "self-harness-no-boundary",
		},
		{
			"recoverable DoS verdict is not a converted crash",
			verifyVMCrashInputs{IPSFound: true, IPSPostTrigger: true, Verdict: "null-deref-dos"},
			"crashed_unverified", "null-deref-dos",
		},
		{
			"control reproduced the same victim fault",
			verifyVMCrashInputs{IPSFound: true, IPSPostTrigger: true, ControlAlsoCrashed: true, Verdict: "controlled-write-candidate"},
			"crashed_unverified", "control-also-crashed-environmental",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, verdict := verifyVMTerminalStatus(tc.in)
			if status != tc.wantStatus || verdict != tc.wantVerdict {
				t.Fatalf("got status=%q verdict=%q want %q/%q", status, verdict, tc.wantStatus, tc.wantVerdict)
			}
		})
	}
}

// Regression: none of the pre-existing crash-signal classifications may shift.
func TestVerifyVMTerminalStatusPreservesSignalPathBehaviour(t *testing.T) {
	cases := []struct {
		name        string
		in          verifyVMCrashInputs
		wantStatus  string
		wantVerdict string
	}{
		{"kernel panic wins over everything", verifyVMCrashInputs{PanicFound: true, ControlAlsoCrashed: true}, "crashed", "kernel-panic"},
		{"panic keeps a parsed verdict", verifyVMCrashInputs{PanicFound: true, Verdict: "controlled-write-candidate"}, "crashed", "controlled-write-candidate"},
		{"signal + ips stays crashed", verifyVMCrashInputs{CrashSignal: "SIGSEGV", IPSFound: true, IPSPostTrigger: true, Verdict: "no-far"}, "crashed", "crash-SIGSEGV"},
		{"signal + ips without post-trigger provenance still crashed", verifyVMCrashInputs{CrashSignal: "SIGBUS", IPSFound: true, Verdict: "controlled-read-candidate"}, "crashed", "controlled-read-candidate"},
		{"signal self-harness downgraded", verifyVMCrashInputs{CrashSignal: "SIGSEGV", IPSFound: true, SelfHarness: true}, "crashed_unverified", "self-harness-no-boundary"},
		{"signal with no ips is unproven", verifyVMCrashInputs{CrashSignal: "SIGSEGV"}, "crashed_unverified", "crash-SIGSEGV-no-ips"},
		{"wedged guest is a suspected panic", verifyVMCrashInputs{GuestWedged: true}, "crashed_unverified", "guest-wedged-suspected-panic-no-log"},
		{"control differential still dominates the signal path", verifyVMCrashInputs{CrashSignal: "SIGSEGV", IPSFound: true, ControlAlsoCrashed: true}, "crashed_unverified", "control-also-crashed-environmental"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, verdict := verifyVMTerminalStatus(tc.in)
			if status != tc.wantStatus || verdict != tc.wantVerdict {
				t.Fatalf("got status=%q verdict=%q want %q/%q", status, verdict, tc.wantStatus, tc.wantVerdict)
			}
		})
	}
}

// A run error must never mask a captured crash, and must still surface when nothing crashed.
func TestVerifyVMTerminalStatusRunFailureDoesNotMaskCapturedCrash(t *testing.T) {
	if status, _ := verifyVMTerminalStatus(verifyVMCrashInputs{RunFailed: true, IPSFound: true, IPSPostTrigger: true}); status != "crashed" {
		t.Fatalf("captured post-trigger crash must outrank the run error, got %q", status)
	}
	if status, _ := verifyVMTerminalStatus(verifyVMCrashInputs{RunFailed: true}); status != "" {
		t.Fatalf("bare run failure must fall through to the run-error branch, got %q", status)
	}
}

func TestVerifyVMIPSBaselineParsesAndFailsClosed(t *testing.T) {
	set, ok := verifyVMIPSBaseline("vm", func(string, int, string) (string, error) {
		return "  /Library/Logs/DiagnosticReports/a.ips \n/Users/x/b.ips\nnot-a-report.log\n\n", nil
	})
	if !ok {
		t.Fatal("successful probe must report ok")
	}
	if len(set) != 2 || !set["/Library/Logs/DiagnosticReports/a.ips"] || !set["/Users/x/b.ips"] {
		t.Fatalf("unexpected baseline set %v", set)
	}

	// FAIL CLOSED: an unreadable baseline is unobservable, never "nothing existed". Reporting
	// ok=true here would let a stale .ips masquerade as post-trigger evidence.
	if _, ok := verifyVMIPSBaseline("vm", func(string, int, string) (string, error) {
		return "", errors.New("guest unreachable")
	}); ok {
		t.Fatal("failed baseline probe must report ok=false so the caller falls back to signal-only admission")
	}

	// An empty guest with a working probe is a provable empty baseline, not a failure.
	if set, ok := verifyVMIPSBaseline("vm", func(string, int, string) (string, error) { return "", nil }); !ok || len(set) != 0 {
		t.Fatalf("clean empty guest must be ok with an empty set, got ok=%v set=%v", ok, set)
	}
}
