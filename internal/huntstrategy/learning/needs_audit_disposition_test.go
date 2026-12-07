package learning

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestNeedsAuditWeakProofRowResolvesInsteadOfRotting is the RED case for the
// 13-row backlog: a needs_audit row with a BLANK path whose only matching
// finding is excluded from ConfirmedFindings() by findingHasWeakProof had no
// live resolution branch at all and stayed unresolved forever.
func TestNeedsAuditWeakProofRowResolvesInsteadOfRotting(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	corpusEvidence := filepath.Join(root, "data", "learning", ExternalResearchCorpusDirName, "some-talk", "transcript.txt")
	writeJSONLine(t, FindingsFile(), Finding{
		Unix:     1787054040,
		Surface:  "ios imessage attachment parsers",
		Strategy: "structure-preserving",
		Kind:     "leak",
		Evidence: corpusEvidence,
	})
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix:     1787054040,
		Surface:  "ios imessage attachment parsers",
		Strategy: "structure-preserving",
		Reason:   "loop pre-screen: reject-before-triage / do-not-package",
	})

	confirmed := ConfirmedFindings()
	if len(confirmed) != 0 {
		t.Fatalf("ConfirmedFindings()=%d, want 0 — the weak-proof exclusion must NOT be widened", len(confirmed))
	}
	st := NeedsAuditStatsForFindings(confirmed)
	if st.UnresolvedRows != 0 || st.ResolvedRows != 1 {
		t.Fatalf("stats unresolved=%d resolved=%d, want 0/1", st.UnresolvedRows, st.ResolvedRows)
	}
	if got := st.StatusCounts["suppressed-weak-proof"]; got != 1 {
		t.Fatalf("suppressed-weak-proof count=%d, want 1 (statuses=%v)", got, st.StatusCounts)
	}
}

// TestNeedsAuditOrdinaryMissingPackageRowStaysUnresolved is the opposite-edge
// test: the weak-proof branch must not resolve a row that is genuinely live
// audit debt. Same blank path, but its matching finding has real evidence.
func TestNeedsAuditOrdinaryMissingPackageRowStaysUnresolved(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	writeJSONLine(t, FindingsFile(), Finding{
		Unix:     1786682570,
		Surface:  "Continuity BLE advertisement ingest",
		Strategy: "guardpage-oob-lab",
		Kind:     "crash",
		Evidence: filepath.Join(root, "work", "evidence", "real.panic"),
	})
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix:     1786682570,
		Surface:  "Continuity BLE advertisement ingest",
		Strategy: "guardpage-oob-lab",
		Reason:   "independent re-challenge REFUTED",
	})

	st := NeedsAuditStatsForFindings(ConfirmedFindings())
	if st.UnresolvedRows != 1 || st.ResolvedRows != 0 {
		t.Fatalf("stats unresolved=%d resolved=%d, want 1/0 — real audit debt must stay visible", st.UnresolvedRows, st.ResolvedRows)
	}
}

// TestNeedsAuditTerminalDispositionResolvesRow covers the second population:
// a row that was never banked as a finding at all, so no finding-side key
// exists. A typed terminal disposition is its only resolution path.
func TestNeedsAuditTerminalDispositionResolvesRow(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix:     1787199680,
		Surface:  "Container Manager / AppData TCC / sandbox containers",
		Strategy: "appgroup-entitlement-noteamid-crossaccess",
		Reason:   "independent re-challenge REFUTED",
	})

	if st := NeedsAuditStatsForFindings(nil); st.UnresolvedRows != 1 {
		t.Fatalf("pre-disposition unresolved=%d, want 1", st.UnresolvedRows)
	}
	updated, err := SetNeedsAuditDisposition(1787199680,
		"Container Manager / AppData TCC / sandbox containers",
		"appgroup-entitlement-noteamid-crossaccess", "rechallenge-refuted")
	if err != nil || updated != 1 {
		t.Fatalf("SetNeedsAuditDisposition updated=%d err=%v, want 1/nil", updated, err)
	}
	st := NeedsAuditStatsForFindings(nil)
	if st.UnresolvedRows != 0 || st.ResolvedRows != 1 {
		t.Fatalf("post-disposition unresolved=%d resolved=%d, want 0/1", st.UnresolvedRows, st.ResolvedRows)
	}
	if got := st.StatusCounts["dispositioned-rechallenge-refuted"]; got != 1 {
		t.Fatalf("dispositioned status count=%d, want 1 (statuses=%v)", got, st.StatusCounts)
	}
	// The writer must round-trip the typed column back into the ledger.
	rows := ListNeedsAuditFindings(0)
	if len(rows) != 1 || rows[0].Disposition != "rechallenge-refuted" {
		t.Fatalf("ledger round-trip rows=%d disposition=%q", len(rows), rows[0].Disposition)
	}
}

// TestNeedsAuditNonTerminalDispositionMustNotResolve is the must-still-fail
// guard: a disposition outside the typed enum (a typo, or the deliberately
// non-terminal "upgradeable real candidate" class) must be REJECTED by the
// writer and must never clear a row if it reaches the ledger some other way.
func TestNeedsAuditNonTerminalDispositionMustNotResolve(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix:        1788000001,
		Surface:     "example",
		Strategy:    "upgradeable",
		Disposition: "upgradeable-real-candidate",
	})
	st := NeedsAuditStatsForFindings(nil)
	if st.UnresolvedRows != 1 || st.ResolvedRows != 0 {
		t.Fatalf("non-terminal disposition unresolved=%d resolved=%d, want 1/0", st.UnresolvedRows, st.ResolvedRows)
	}
	if _, err := SetNeedsAuditDisposition(1788000001, "example", "upgradeable", "rechallange-refuted"); err == nil {
		t.Fatal("writer accepted a typo'd disposition; the enum must reject it")
	} else if !strings.Contains(err.Error(), "rechallenge-refuted") {
		t.Fatalf("rejection must name the allowed enum, got %v", err)
	}
	if _, err := SetNeedsAuditDisposition(1788000001, "example", "upgradeable", "upgradeable-real-candidate"); err == nil {
		t.Fatal("writer accepted a non-terminal class; upgradeable rows must stay live audit debt")
	}
	if st := NeedsAuditStatsForFindings(nil); st.UnresolvedRows != 1 {
		t.Fatalf("post-rejection unresolved=%d, want 1", st.UnresolvedRows)
	}
}

// TestNeedsAuditDispositionNeverOverridesRealPackageStatus keeps package truth
// authoritative: a row that already resolves through a real package directory
// must keep that status, not be relabelled by its disposition column.
func TestNeedsAuditDispositionNeverOverridesRealPackageStatus(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	pkg := filepath.Join(root, "submissions", "1788000002-example")
	writePackageStatusForTest(t, pkg, "sent")
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1788000002, Surface: "example", Strategy: "sent-row",
		Path: pkg, Disposition: "prescreen-reject",
	})

	st := NeedsAuditStatsForFindings(nil)
	if got := st.StatusCounts["sent"]; got != 1 {
		t.Fatalf("package status must win over disposition, statuses=%v", st.StatusCounts)
	}
	if st.UnresolvedRows != 0 {
		t.Fatalf("unresolved=%d, want 0", st.UnresolvedRows)
	}
}
