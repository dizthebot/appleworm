package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A submission shipped a Gate-0 "crash artifact" that was the PoC's own harness faulting at a
// near-NULL address, and Apple closed the report for exactly those two reasons. The old
// self-inflicted check only looked at artifacts whose FILENAME contained "targetflag", so a file
// named crash_<digits>.ips skipped validation entirely. Both defects are structured fields on the
// parsed report, so the gate must key off those, for every crash artifact, whatever it is named.
const harnessNearNullIPS = `{"app_name":"pdfkit_race_poc","timestamp":"2026-08-31 23:24:44.0000 +0200",
"bug_type":"309","procName":"pdfkit_race_poc","procPath":"\/Users\/USER\/*\/pdfkit_race_poc",
"userID":501,"osVersion":{"train":"macOS 27.0","build":"26A5421a"},
"exception":{"codes":"0x0000000000000001, 0x00000000000003ca","rawCodes":[1,970],
"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":"KERN_INVALID_ADDRESS at 0x00000000000003ca"},
"faultingThread":0,
"threads":[{"triggered":true,"frames":[{"imageOffset":170912,"symbol":"CGGStackRestore","imageIndex":0}],
"threadState":{"far":{"value":970}}}],
"usedImages":[{"name":"CoreGraphics","base":1,"path":"\/System\/Library\/Frameworks\/CoreGraphics.framework\/CoreGraphics"}]}`

func writeCrashArtifact(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	ev := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(ev, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ev, name), []byte(harnessNearNullIPS), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	return dir
}

func TestPackageCrashArtifactFlagsHarnessCrashRegardlessOfFilename(t *testing.T) {
	// crash_232444.ips is the shape that shipped; targetflag_*.ips is the only shape the old
	// filename-gated check would have caught. Both must be rejected now.
	for _, name := range []string{"crash_232444.ips", "targetflag_capture.ips", "evidence.crash"} {
		issues := packageCrashArtifactIssues(writeCrashArtifact(t, name))
		var harness, nearNull bool
		for _, is := range issues {
			if strings.Contains(is, "faults inside our own harness") {
				harness = true
			}
			if strings.Contains(is, "null-deref-dos") {
				nearNull = true
			}
		}
		if !harness {
			t.Errorf("%s: expected a self-harness issue, got %v", name, issues)
		}
		if !nearNull {
			t.Errorf("%s: expected a near-NULL DoS issue, got %v", name, issues)
		}
	}
}

func TestPackageCrashArtifactIgnoresNonCrashFiles(t *testing.T) {
	dir := writeCrashArtifact(t, "crash_232444.ips")
	// A same-content file that is not a crash artifact must not be parsed as one.
	if err := os.WriteFile(filepath.Join(dir, "evidence", "notes.txt"), []byte(harnessNearNullIPS), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, want := len(packageCrashArtifactIssues(dir)), 2; got != want {
		t.Errorf("expected %d issues from the single crash artifact, got %d", want, got)
	}
}

func TestPackageCrashArtifactCleanOnDistinctVictim(t *testing.T) {
	dir := t.TempDir()
	ev := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(ev, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	clean := strings.NewReplacer(
		`"procName":"pdfkit_race_poc"`, `"procName":"QuickLookUIService"`,
		`"procPath":"\/Users\/USER\/*\/pdfkit_race_poc"`, `"procPath":"\/System\/Library\/Frameworks\/QuickLookUI.framework\/QuickLookUIService"`,
		`0x00000000000003ca`, `0x00000001a5b18000`,
		`"rawCodes":[1,970]`, `"rawCodes":[1,7108663296]`,
		`"far":{"value":970}`, `"far":{"value":7108663296}`,
	).Replace(harnessNearNullIPS)
	if err := os.WriteFile(filepath.Join(ev, "victim.ips"), []byte(clean), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if issues := packageCrashArtifactIssues(dir); len(issues) != 0 {
		t.Errorf("distinct-victim artifact should pass, got %v", issues)
	}
}
