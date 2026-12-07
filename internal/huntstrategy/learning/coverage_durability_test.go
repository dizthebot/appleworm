package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// writeRotatedEvidenceRow appends one offline-method (no target trigger) pre-target outcome row
// whose evidence file EXISTED when the attempt ran and has since been reaped.
func writeRotatedEvidenceRow(t *testing.T, root, location string) {
	t.Helper()
	ev := filepath.Join(root, "evidence-"+location+".txt")
	if err := os.WriteFile(ev, []byte("disasm diff notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	RecordOutcome(AttemptResult{
		Surface: "AppleM2ScalerCSCDriver", Strategy: "variant-diff", Outcome: "rejected",
		Class: "kernel-memory-corruption", Method: "disasm-diff", Location: location,
		Build: "25G72", Evidence: ev,
		PreTargetBlocked: true, PreTargetBlockedSet: true,
	})
	// The lead workspace is reaped on lease release; the ledger row survives, the file does not.
	if err := os.Remove(ev); err != nil {
		t.Fatal(err)
	}
}

// TestRebuildCoverageKeepsCellWhoseEvidenceFileWasReaped is the RED test for the measured
// 3720 -> 1076 coverage regression: the rebuild re-evaluated os.Stat(evidence) against the LIVE
// filesystem, so a cell legitimately earned months ago vanished the moment its evidence file was
// rotated. Coverage is a historical exploration record; a rebuild may never lose a cell that the
// ledger still proves was earned.
func TestRebuildCoverageKeepsCellWhoseEvidenceFileWasReaped(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	writeRotatedEvidenceRow(t, root, "com.apple.driver.AppleM2ScalerCSCDriver:finish_object_event")

	if n := RebuildCoverageFromOutcomes(); n != 1 {
		t.Fatalf("rebuilt cells=%d, want 1: a reaped evidence FILE must not erase the earned cell", n)
	}
	cells := CoverageCells("", "", "AppleM2ScalerCSCDriver", "")
	if len(cells) != 1 {
		t.Fatalf("coverage -location AppleM2ScalerCSCDriver returned %d cells, want 1", len(cells))
	}
}

// TestRebuildCoverageStillRejectsProseOnlyPreTargetAttempt is the must-still-fail opposite edge:
// relaxing the file-existence test may NOT let a prose-only "I looked at it" stamp a cell. The
// admission still requires a recorded evidence PATH.
func TestRebuildCoverageStillRejectsProseOnlyPreTargetAttempt(t *testing.T) {
	SetDataRoot(t.TempDir())
	for _, ev := range []string{"", "leaked 32 bytes: 41 42 43", "I read the disassembly"} {
		RecordOutcome(AttemptResult{
			Surface: "AppleM2ScalerCSCDriver", Strategy: "variant-diff", Outcome: "rejected",
			Class: "kernel-memory-corruption", Method: "disasm-diff", Location: "kext:prose-only",
			Build: "25G72", Evidence: ev,
			PreTargetBlocked: true, PreTargetBlockedSet: true,
		})
	}
	if n := RebuildCoverageFromOutcomes(); n != 0 {
		t.Fatalf("rebuilt cells=%d, want 0: prose-only pre-target attempts must never stamp a cell", n)
	}
}

// TestRebuildCoverageIsMonotone: a rebuild merges into the matrix. A cell earned by a ledger row
// that has since been rotated out of outcomes.jsonl must not be silently dropped by the next
// rebuild, because the rebuild REPLACED the whole file.
func TestRebuildCoverageIsMonotone(t *testing.T) {
	SetDataRoot(t.TempDir())
	if !RecordCoverage("tcc/sandbox-data", "static-audit", "sharedfilelistd:openStore", "25F84", "rejected", false, "", "", 1) {
		t.Fatal("seed cell must be written")
	}
	RecordOutcome(AttemptResult{
		Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "parsed",
		Class: "memory-safety-codec", Method: "structure-preserving-fuzz", Location: "ImageIO:exr",
		Build: "26A428",
	})
	RebuildCoverageFromOutcomes()
	if got := len(CoverageCells("", "", "sharedfilelistd", "")); got != 1 {
		t.Fatalf("pre-existing cell count=%d, want 1: rebuild must merge, not replace", got)
	}
	if got := len(CoverageCells("", "", "ImageIO:exr", "")); got != 1 {
		t.Fatalf("rebuilt cell count=%d, want 1", got)
	}
}

// TestRecordCoverageRefusesToOverwriteCorruptMatrix: loadCoverageLocked ignored the unmarshal
// error and returned an empty map, after which saveCoverageLocked persisted it — a single
// truncated read replaced the entire matrix with one cell. Fail loud instead.
func TestRecordCoverageRefusesToOverwriteCorruptMatrix(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	if !RecordCoverage("type-confusion", "runtime-trace", "CoreFoo:decode", "25F80", "parsed", false, "", "", 1) {
		t.Fatal("seed cell must be written")
	}
	path := filepath.Join(root, "coverage.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b[:len(b)/2], 0o644); err != nil { // truncated write / partial read
		t.Fatal(err)
	}
	if RecordCoverage("tcc/sandbox-data", "static-audit", "other:leaf", "25F80", "parsed", false, "", "", 2) {
		t.Fatal("RecordCoverage must refuse to write over an unreadable matrix")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]CoverageCell
	if json.Unmarshal(after, &m) == nil && len(m) == 1 {
		t.Fatal("corrupt matrix was replaced by a single fresh cell — the whole history was lost")
	}
	if len(after) != len(b[:len(b)/2]) {
		t.Fatalf("corrupt matrix file was rewritten (%d -> %d bytes); it must be left intact for repair", len(b[:len(b)/2]), len(after))
	}
}

// TestRecordCoverageStillWritesOnHealthyMatrix is the opposite edge for the fail-loud read.
func TestRecordCoverageStillWritesOnHealthyMatrix(t *testing.T) {
	SetDataRoot(t.TempDir())
	if !RecordCoverage("type-confusion", "runtime-trace", "CoreFoo:decode", "25F80", "parsed", false, "", "", 1) {
		t.Fatal("first cell must be written")
	}
	if !RecordCoverage("tcc/sandbox-data", "static-audit", "other:leaf", "25F80", "parsed", false, "", "", 2) {
		t.Fatal("second cell must be written on a healthy matrix")
	}
	if got := len(CoverageCells("", "", "", "")); got != 2 {
		t.Fatalf("cells=%d, want 2", got)
	}
}

// TestRebuildCoverageReplaysTheWriteTimeRefusal is the must-still-fail guard on the new typed
// admission field: Observe correctly REFUSED this attempt (its evidence path did not exist when
// the attempt ran), so no later rebuild may resurrect the cell just because the path is
// well-formed. The decision is provenance, not a re-derivation.
func TestRebuildCoverageReplaysTheWriteTimeRefusal(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{
		Surface: "AppleM2ScalerCSCDriver", Strategy: "variant-diff", Outcome: "rejected",
		Class: "kernel-memory-corruption", Method: "disasm-diff", Location: "kext:never-written",
		Build: "25G72", Evidence: "work/leads/absent/evidence/never-written.txt",
		PreTargetBlocked: true, PreTargetBlockedSet: true,
	})
	if got := len(CoverageCells("", "", "kext:never-written", "")); got != 0 {
		t.Fatalf("Observe stamped %d cells for an absent evidence path, want 0", got)
	}
	RebuildCoverageFromOutcomes()
	if got := len(CoverageCells("", "", "kext:never-written", "")); got != 0 {
		t.Fatalf("rebuild resurrected %d cells Observe had refused, want 0", got)
	}
}

// TestRebuildCoverageReplaysTheWriteTimeAdmission is its positive twin: a row Observe ADMITTED
// keeps its cell on rebuild even after the evidence file is reaped.
func TestRebuildCoverageReplaysTheWriteTimeAdmission(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	ev := filepath.Join(root, "cycle-22-disasm-diff.txt")
	if err := os.WriteFile(ev, []byte("diff\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	Observe(AttemptResult{
		Surface: "AppleM2ScalerCSCDriver", Strategy: "variant-diff", Outcome: "rejected",
		Class: "kernel-memory-corruption", Method: "disasm-diff", Location: "kext:admitted",
		Build: "25G72", Evidence: ev,
		PreTargetBlocked: true, PreTargetBlockedSet: true,
	})
	if got := len(CoverageCells("", "", "kext:admitted", "")); got != 1 {
		t.Fatalf("Observe recorded %d cells, want 1", got)
	}
	if err := os.Remove(ev); err != nil { // lease release reaps the workspace
		t.Fatal(err)
	}
	RebuildCoverageFromOutcomes()
	if got := len(CoverageCells("", "", "kext:admitted", "")); got != 1 {
		t.Fatalf("rebuild dropped %d/1 admitted cells after evidence rotation", got)
	}
}

func TestObservePreTargetAttemptUpdatesLeadWorkspace(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	ev := filepath.Join(root, "typed_xpc_probe.txt")
	if err := os.WriteFile(ev, []byte("PROXY_ERROR=NSCocoaErrorDomain Code=4097\nINTERRUPTED\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lead := "cfnetwork-resumable-upload-state-26a428"
	_, _ = ObserveWithDiagnostics(AttemptResult{
		Lead: lead, Surface: "CFNetwork-resumable-upload", Strategy: "typed-nsurlsessiond-admission",
		Outcome: "hold", Class: "type-confusion", Method: "runtime-trace",
		Location: "CFNetwork:-[__NSCFResumableUploadState createResumeDataForTaskInfo:]", Build: "26A428",
		Evidence: ev, Note: "typed NSXPC ping returned Cocoa 4097 before method dispatch",
		PreTargetBlocked: true, PreTargetBlockedSet: true,
	})
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	dossier, ok := LeadDossierFor(info)
	if !ok {
		t.Fatal("pre-target attempt wrote outcome/feedback but did not update the lead workspace")
	}
	if dossier.AttemptCount != 1 {
		t.Fatalf("attempt_count=%d, want 1", dossier.AttemptCount)
	}
	if dossier.LastEvidence != ev {
		t.Fatalf("last_evidence=%q, want %q", dossier.LastEvidence, ev)
	}
	if dossier.LastOutcome != "hold" {
		t.Fatalf("last_outcome=%q, want hold", dossier.LastOutcome)
	}
	if len(dossier.Recent) != 1 || dossier.Recent[0].Evidence != ev {
		t.Fatalf("recent=%+v, want one entry carrying evidence %q", dossier.Recent, ev)
	}
}
