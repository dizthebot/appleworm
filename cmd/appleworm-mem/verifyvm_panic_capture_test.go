package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The auto-rebooted-guest class: XNU panics, the Apple-silicon guest reboots on its own, and by
// the time the run deadline expires `echo vmok` answers again. The old gate (`runErr != nil` AND
// guest unreachable) skipped the collector on exactly that shape, so a reproducible whole-kernel
// death reported status=timeout with empty crash fields while the .panic sat unread in the guest.
func TestVerifyVMPanicProbeNeededCoversAutoRebootedGuest(t *testing.T) {
	if !verifyVMPanicProbeNeeded("") {
		t.Fatal("no userspace artifact captured must probe for a kernel panic report")
	}
	// The probe receives only parsed faulting evidence; adoption state cannot suppress it.
	if verifyVMPanicProbeNeeded("_smbfs_readlink") {
		t.Fatal("a parsed faulting function must suppress the panic probe")
	}
	if verifyVMPanicProbeNeeded("  ") == false {
		t.Fatal("whitespace-only faulting function is no artifact and must still probe")
	}
}

// Missing/duplicate-artifact test: a panic report that already existed BEFORE the trigger proves
// nothing about this run and must never become a fabricated kernel-panic Gate-0 artifact.
func TestVerifyVMAdoptablePanicPathsDropsPreTriggerReports(t *testing.T) {
	const stale = "/Library/Logs/DiagnosticReports/Kernel-2026-08-01-000000.panic"
	const fresh = "/Library/Logs/DiagnosticReports/Kernel-2026-08-30-101010.panic"
	baseline := map[string]bool{stale: true}

	if got := verifyVMAdoptablePanicPaths(stale+"\n", baseline, true); len(got) != 0 {
		t.Fatalf("pre-trigger panic report must not be adoptable, got %v", got)
	}
	// Opposite edge: a report absent from the baseline is exactly the artifact this run needs.
	got := verifyVMAdoptablePanicPaths(" \n"+stale+"\n"+fresh+"\n", baseline, true)
	if len(got) != 1 || got[0] != fresh {
		t.Fatalf("post-trigger panic report must survive filtering, got %v", got)
	}
	// An unobservable baseline must not delete the capture path that predates any baseline.
	if got := verifyVMAdoptablePanicPaths(stale, baseline, false); len(got) != 1 || got[0] != stale {
		t.Fatalf("failed baseline probe must keep candidates, got %v", got)
	}
}

func TestVerifyVMPanicBaselineFailsOpenOnProbeError(t *testing.T) {
	set, ok := verifyVMPanicBaseline("vm", func(string, int, string) (string, error) {
		return "", errors.New("guest unreachable")
	})
	if ok || set != nil {
		t.Fatalf("failed probe must report ok=false, got ok=%v set=%v", ok, set)
	}
	set, ok = verifyVMPanicBaseline("vm", func(string, int, string) (string, error) {
		return "/Library/Logs/DiagnosticReports/Kernel-1.panic\n\n", nil
	})
	if !ok || len(set) != 1 || !set["/Library/Logs/DiagnosticReports/Kernel-1.panic"] {
		t.Fatalf("successful probe must record the listed report, got ok=%v set=%v", ok, set)
	}
}

// Missing-artifact test: an empty copy-out is not a captured artifact, so the collector must
// report failure instead of claiming a kernel panic from a zero-byte file.
func TestCollectVerifyVMPanicRequiresNonEmptyCopyOut(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, _, ok := collectVerifyVMPanic("vm", []string{"/Library/Logs/DiagnosticReports/Kernel-1.panic"},
		func(string, int, string) (string, error) { return "   \n", nil }); ok {
		t.Fatal("empty copy-out must not count as a captured panic artifact")
	}

	// Opposite edge: a real panic report persists to a durable host path and parses.
	const panicText = "panic(cpu 3 caller 0xfffffe000ba4a1ec): Kernel data abort\n" +
		"Backtrace:\nlr: 0xfffffe000ba4a1ec  fp: 0xfffffe0012345678\n"
	evPath, rep, ok := collectVerifyVMPanic("vm", []string{"/Library/Logs/DiagnosticReports/Kernel-2.panic"},
		func(string, int, string) (string, error) { return panicText, nil })
	if !ok {
		t.Fatal("a non-empty panic report must be captured")
	}
	if !strings.HasPrefix(evPath, filepath.Join("work", "verify-vm-evidence")) {
		t.Fatalf("panic must persist under the durable evidence dir, got %q", evPath)
	}
	data, err := os.ReadFile(evPath)
	if err != nil || string(data) != panicText {
		t.Fatalf("persisted panic must match the guest bytes: err=%v", err)
	}
	_ = rep
}

// A failed guest command can return a partial report plus stderr through
// CombinedOutput. Nonempty bytes alone must never prove a completed copy-out.
func TestCollectVerifyVMPanicRejectsFailedCopyOut(t *testing.T) {
	t.Chdir(t.TempDir())
	const path = "/Library/Logs/DiagnosticReports/Kernel-partial.panic"
	const partial = `{"bug_type":"210","panicString":"partial panic report"}`
	if evPath, _, ok := collectVerifyVMPanic("vm", []string{path},
		func(string, int, string) (string, error) { return partial, errors.New("guest read failed") }); ok || evPath != "" {
		t.Fatalf("failed copy-out became evidence: path=%q captured=%v", evPath, ok)
	}
	if _, err := os.Stat(filepath.Join("work", "verify-vm-evidence", "vm_Kernel-partial.panic")); !os.IsNotExist(err) {
		t.Fatalf("failed copy-out must not persist as evidence, stat error=%v", err)
	}
}

func TestCollectVerifyVMPanicSkipsFailedCopyOutForReadableCandidate(t *testing.T) {
	t.Chdir(t.TempDir())
	const first = "/Library/Logs/DiagnosticReports/Kernel-partial.panic"
	const second = "/Library/Logs/DiagnosticReports/Kernel-complete.panic"
	const complete = `{"bug_type":"210","panicString":"complete panic report"}`
	evPath, rep, ok := collectVerifyVMPanic("vm", []string{first, second},
		func(_ string, _ int, command string) (string, error) {
			if command == "cat "+first {
				return "partial copy", errors.New("guest read failed")
			}
			if command != "cat "+second {
				t.Fatalf("unexpected read %q", command)
			}
			return complete, nil
		})
	if !ok || filepath.Base(evPath) != "vm_Kernel-complete.panic" || rep.Verdict != "kernel-panic" {
		t.Fatalf("readable later candidate not captured: %q %+v %v", evPath, rep, ok)
	}
	data, err := os.ReadFile(evPath)
	if err != nil || string(data) != complete {
		t.Fatalf("complete copy-out changed: %q %v", data, err)
	}
}

// The captured panic must still drive the terminal status to a real crash, and the collector's
// filtering must not be able to promote a run that captured nothing.
func TestPanicCaptureDrivesTerminalStatus(t *testing.T) {
	if status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{PanicFound: true}); status != "crashed" || verdict != "kernel-panic" {
		t.Fatalf("captured panic must be crashed/kernel-panic, got %s/%s", status, verdict)
	}
	if status, _ := verifyVMTerminalStatus(verifyVMCrashInputs{RunFailed: true}); status != "" {
		t.Fatalf("a failed run with no artifact must stay non-terminal, got %q", status)
	}
}

// The truncated `run_output` field is navigation; the raw transcript must survive with a path and
// a hash, because a lane whose evidence IS the transcript loses its head to lastN(...,1500) and
// the clone that held the bytes is deleted seconds later.
func TestPersistVerifyVMRunOutputKeepsRawBytes(t *testing.T) {
	t.Chdir(t.TempDir())

	// Must-still-fail: an empty run writes no stray artifact and claims no hash.
	if path, sum, ok := persistVerifyVMRunOutput("vm", "  \n "); ok || path != "" || sum != "" {
		t.Fatalf("empty run output must not be persisted, got %q %q %v", path, sum, ok)
	}

	head := strings.Repeat("R S=2 L=16 r0 n=16 hd=1 tl=14 z0=14\n", 200)
	full := head + "B S=2 L=17 r0\nHB 0\n"
	path, sum, ok := persistVerifyVMRunOutput("vm", full)
	if !ok {
		t.Fatal("non-empty run output must be persisted")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("raw run output unreadable: %v", err)
	}
	if string(data) != full {
		t.Fatal("persisted run output must be byte-identical to the guest transcript")
	}
	// The head that the truncated summary field drops is exactly what must survive on disk.
	if strings.Contains(lastN(full, 1500), "R S=2 L=16 r0 n=16 hd=1 tl=14 z0=14\nR") == false {
		t.Skip("cap no longer truncates this fixture")
	}
	if !strings.HasPrefix(string(data), "R S=2 L=16 r0") {
		t.Fatal("persisted output must retain the head the summary field truncates")
	}
	if len(sum) != 64 {
		t.Fatalf("persisted output must carry a sha256, got %q", sum)
	}
}

// A defensive lock-invariant assertion panic (kernel-panic-assertion-dos, the UDF 1790297205
// class) is a real captured panic but a recoverable DoS: it must bank as crashed_unverified with
// its DoS verdict, never as a clean "crashed" win, while a genuine memory-corruption kernel panic
// still lands as crashed/kernel-panic.
func TestDefensiveLockAssertionPanicIsUnverifiedDoS(t *testing.T) {
	if !isDoSVerdict("kernel-panic-assertion-dos") {
		t.Fatal("isDoSVerdict(kernel-panic-assertion-dos) = false, want true: a defensive lock assertion is a recoverable DoS")
	}
	if status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{PanicFound: true, Verdict: "kernel-panic-assertion-dos"}); status != "crashed_unverified" || verdict != "kernel-panic-assertion-dos" {
		t.Fatalf("defensive assertion panic must be crashed_unverified/kernel-panic-assertion-dos, got %s/%s", status, verdict)
	}
	// Opposite edge: a real memory-corruption kernel panic must still bank as a clean crash.
	if status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{PanicFound: true, Verdict: "kernel-panic"}); status != "crashed" || verdict != "kernel-panic" {
		t.Fatalf("real kernel corruption panic must stay crashed/kernel-panic, got %s/%s", status, verdict)
	}
}
