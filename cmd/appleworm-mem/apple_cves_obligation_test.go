package main

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

// anchorLearningToRepo points the learning store at THIS checkout's data/learning
// so the derived obligation is resolved against the real shipping ledger, not a
// temp fixture. Returns the repo root.
func anchorLearningToRepo(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatal(err)
	}
	root := strings.TrimSpace(string(out))
	learning.SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	return root
}

// The structural gap: a parked row carried NO prescribed obligation because
// nothing DERIVED one. The fixer must derive it from the row's structured
// fields (component + coverage lane) onto the exact ledger key, so the Phase-1
// gate finally has something to check instead of parking forever.
func TestAppleCVEFixMissReviewDerivesExactObligationForParkedRow(t *testing.T) {
	anchorLearningToRepo(t)
	ctx := context.Background()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID: "CVE-2026-86950", AdvisoryURL: "https://support.apple.com/en-us/149228",
			ReleaseName: "iOS 26.7.1 and iPadOS 26.7.1", Product: "iOS", Version: "26.7.1",
			Component: "CoreGraphics", Category: "remote_code_execution", VulnClass: "memory corruption",
			Impact: "Processing maliciously crafted file may lead to arbitrary code execution.",
			Status: "needs-diff", StatusSubstatus: "queued-diff",
			StatusReason:     "variant diff inputs supplied; evidence recorded in diff_evidence",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-86950-ios-26-7-1-coregraphics",
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fixAppleCVEMissReviews(ctx, store, rows); err != nil {
		t.Fatal(err)
	}
	got, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("rows=%d", len(got))
	}
	row := got[0]
	if row.MissReviewStatus != "in-progress" || row.MissReviewSubstatus != intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending {
		t.Fatalf("parked row review=%s/%s, want in-progress/prescribed-fix-pending", row.MissReviewStatus, row.MissReviewSubstatus)
	}
	if row.PrescribedDurableFix == nil {
		t.Fatalf("parked row carries NO derived obligation: %+v", row)
	}
	if row.PrescribedDurableFix.LedgerPath != "data/reachable_parsers.tsv" {
		t.Fatalf("ledgerPath=%q", row.PrescribedDurableFix.LedgerPath)
	}
	if row.PrescribedDurableFix.MatchKey != "coregraphics-path-rasterizer:pdf-path" {
		t.Fatalf("matchKey=%q, want the render lane (not the CGPDF parser sibling)", row.PrescribedDurableFix.MatchKey)
	}
}

// A stored obligation is authoritative: derivation must not overwrite an
// operator-curated key with a different one.
func TestAppleCVEFixMissReviewPreservesStoredObligation(t *testing.T) {
	anchorLearningToRepo(t)
	ctx := context.Background()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const curated = "coregraphics-caller-parameter-geometry:render-dest"
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID: "CVE-2026-86951", AdvisoryURL: "https://support.apple.com/en-us/149229",
			ReleaseName: "iOS 26.7.1", Product: "iOS", Version: "26.7.1",
			Component: "CoreGraphics", Category: "remote_code_execution", VulnClass: "memory corruption",
			Status: "needs-diff", StatusSubstatus: "queued-diff",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-86951-ios-coregraphics",
			PrescribedDurableFix: &intelligence.AppleCVEPrescribedDurableFix{
				LedgerPath: "data/reachable_parsers.tsv", MatchKey: curated,
			},
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fixAppleCVEMissReviews(ctx, store, rows); err != nil {
		t.Fatal(err)
	}
	got, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].PrescribedDurableFix == nil || got[0].PrescribedDurableFix.MatchKey != curated {
		t.Fatalf("stored obligation overwritten: %+v", got[0].PrescribedDurableFix)
	}
}

// Defect C (2026-10-28): the derivation SURFACE reason was passed to
// appleCVEMissReviewStateEvidence as a *fallback*, which is only used when the
// row has NO prior evidence. Every live row already carries status_reason /
// diff_evidence, so the "prescribed obligation obligation-unresolved" marker was
// silently dropped and an operator could not see WHICH rows failed to derive an
// exact obligation (0 rows matched the marker on the runtime host while 2756 rows
// were unresolved).
func TestAppleCVEFixMissReviewSurfacesUnresolvedObligationMarker(t *testing.T) {
	anchorLearningToRepo(t)
	ctx := context.Background()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// "WebRTC" has no ledger coverage_key carrying both tokens, so derivation is
	// unresolved by construction -- and the row already carries evidence, which is
	// exactly the condition that used to swallow the marker.
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID: "CVE-2026-113901", AdvisoryURL: "https://support.apple.com/en-us/1",
			ReleaseName: "macOS 26.7.1", Product: "macOS", Version: "26.7.1",
			Component: "WebRTC", Category: "remote_code_execution", VulnClass: "memory corruption",
			Status: "needs-diff", StatusSubstatus: "queued-diff",
			StatusReason:     "variant diff inputs supplied; evidence recorded in diff_evidence",
			DiffEvidence:     "queued by needs-diff timeout rule",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-113901-macos-webrtc",
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := fixAppleCVEMissReviews(ctx, store, rows); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	ev := got[0].MissReviewEvidence
	if !strings.Contains(ev, "prescribed obligation "+intelligence.AppleCVEAppleObligationUnresolved) {
		t.Fatalf("unresolved obligation not surfaced in evidence: %q", ev)
	}
	// Idempotent: a second pass must not duplicate the marker.
	if strings.Count(ev, "prescribed obligation ") != 1 {
		t.Fatalf("marker duplicated on repeat pass: %q", ev)
	}
	if got[0].PrescribedDurableFix != nil && strings.TrimSpace(got[0].PrescribedDurableFix.MatchKey) != "" {
		t.Fatalf("unresolved row fabricated an obligation: %+v", got[0].PrescribedDurableFix)
	}
}

// Defect A (surfacing): the un/ambiguous-obligation reason must land in
// miss_review_evidence even when the row ALREADY carries status_reason /
// diff_evidence prose. The helper appended its fallback only when nothing else
// was present, so every parked row (all of which carry status_reason) silently
// dropped the marker -- the structural gap was invisible in prose, which is the
// exact silent-park that let CVE-2026-86950 slip.
func TestAppleCVEFixMissReviewSurfacesUnresolvedObligationInEvidence(t *testing.T) {
	anchorLearningToRepo(t)
	ctx := context.Background()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// NoSuchFramework has no coverage_key in the shipping ledger -> unresolved.
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID: "CVE-2026-99999", AdvisoryURL: "https://support.apple.com/en-us/149999",
			ReleaseName: "macOS 26.7.1", Product: "macOS", Version: "26.7.1",
			Component: "NoSuchFramework", Category: "remote_code_execution", VulnClass: "memory corruption",
			Status: "needs-diff", StatusSubstatus: "queued-diff",
			StatusReason:     "variant diff inputs supplied; evidence recorded in diff_evidence",
			DiffEvidence:     "queued by needs-diff timeout rule",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-99999-macos-coregraphics",
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fixAppleCVEMissReviews(ctx, store, rows); err != nil {
		t.Fatal(err)
	}
	got, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].PrescribedDurableFix != nil {
		t.Fatalf("unresolvable component produced an obligation: %+v", got[0].PrescribedDurableFix)
	}
	if !strings.Contains(got[0].MissReviewEvidence, "prescribed obligation "+intelligence.AppleCVEAppleObligationUnresolved) {
		t.Fatalf("parked row did not surface the unresolved obligation in evidence: %q", got[0].MissReviewEvidence)
	}
	if !strings.Contains(got[0].MissReviewEvidence, "queued by needs-diff timeout rule") {
		t.Fatalf("surfacing dropped prior evidence: %q", got[0].MissReviewEvidence)
	}
}

// Defect B (typed detection): an obligation-required row whose obligation cannot
// be DERIVED must be mechanically countable, so it cannot park invisibly. The
// false-green counter is complete-only by contract, so unresolved parked rows
// need their own typed field.
func TestAppleCVEAuditCountsUnresolvedParkedObligation(t *testing.T) {
	anchorLearningToRepo(t)
	unresolved := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-99999", LeadKey: "apple-cve-unresolved", Status: "needs-diff", StatusSubstatus: "queued-diff",
		Component: "NoSuchFramework", Category: "remote_code_execution", VulnClass: "memory corruption",
		MissReviewStatus: "in-progress", MissReviewSubstatus: intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending,
		MissReviewRootCause: "coverage-gap", MissReviewAPPLEWORMChange: "coverage-requeue",
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{unresolved})
	if audit.MissReviewObligationUnresolved != 1 {
		t.Fatalf("unresolved=%d, want 1; issues=%+v", audit.MissReviewObligationUnresolved, audit.Issues)
	}
	// A parked row is honestly pending, not false-green: the complete-only gate
	// must not absorb it.
	if audit.MissReviewObligationUnmet != 0 {
		t.Fatalf("unmet=%d, want 0 (parked row is not complete)", audit.MissReviewObligationUnmet)
	}
	found := false
	for _, issue := range audit.Issues {
		if issue.Kind == intelligence.AppleCVEAppleObligationUnresolved {
			found = true
		}
	}
	if !found {
		t.Fatalf("no typed %q issue emitted; issues=%+v", intelligence.AppleCVEAppleObligationUnresolved, audit.Issues)
	}
}

// Positive twin: a component that DOES resolve to a ledger lane must not be
// counted unresolved, and a derivable parked row must not be counted at all.
func TestAppleCVEAuditUnresolvedCounterExcludesDerivableComponent(t *testing.T) {
	anchorLearningToRepo(t)
	derivable := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-86950", LeadKey: "apple-cve-derivable", Status: "needs-diff", StatusSubstatus: "queued-diff",
		Component: "CoreGraphics", Category: "remote_code_execution", VulnClass: "memory corruption",
		Impact:           "Processing maliciously crafted file may lead to arbitrary code execution.",
		MissReviewStatus: "in-progress", MissReviewSubstatus: intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending,
		MissReviewRootCause: "coverage-gap", MissReviewAPPLEWORMChange: "coverage-requeue",
	}
	if audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{derivable}); audit.MissReviewObligationUnresolved != 0 {
		t.Fatalf("derivable component counted unresolved=%d; issues=%+v", audit.MissReviewObligationUnresolved, audit.Issues)
	}
	// A never-classified row (in-progress, no root-cause/change) requires no
	// obligation and must not inflate the counter.
	bare := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-88888", LeadKey: "apple-cve-bare", Status: "needs-diff", Component: "NoSuchFramework",
		MissReviewStatus: "in-progress", MissReviewSubstatus: intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending,
	}
	if audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{bare}); audit.MissReviewObligationUnresolved != 0 {
		t.Fatalf("obligation-free row counted unresolved=%d; issues=%+v", audit.MissReviewObligationUnresolved, audit.Issues)
	}
}

// Defect D (2026-10-28, the false-green that hid the whole bug): -strict measured
// only COMPLETED rows, so a dead obligation PRODUCER read green -- 0 of 4176
// parked rows carried an obligation while `audit -strict` exited 0. The audit
// must expose how many rows are actually BOUND so a dark producer is visible.
func TestAppleCVEAuditCountsBoundObligations(t *testing.T) {
	bound := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-86950", Status: "covered", MissReviewStatus: "in-progress",
		MissReviewSubstatus: intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending,
		MissReviewRootCause: "coverage-gap", MissReviewAPPLEWORMChange: "coverage-requeue",
		MissReviewEvidence: "parked",
		PrescribedDurableFix: &intelligence.AppleCVEPrescribedDurableFix{
			LedgerPath: "data/reachable_parsers.tsv", MatchKey: "coregraphics-path-rasterizer:pdf-path",
		},
	}
	unbound := bound
	unbound.CVEID = "CVE-2026-113901"
	unbound.PrescribedDurableFix = nil
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{bound, unbound})
	if audit.MissReviewObligationBound != 1 {
		t.Fatalf("MissReviewObligationBound=%d, want 1", audit.MissReviewObligationBound)
	}
	if audit.MissReviewInProgress != 2 {
		t.Fatalf("MissReviewInProgress=%d, want 2", audit.MissReviewInProgress)
	}
}
