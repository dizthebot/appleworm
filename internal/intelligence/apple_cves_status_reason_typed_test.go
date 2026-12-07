package intelligence

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// TestAppleCVEStatusContextForMarkNeverEchoesEvidence is the class-level guard:
// no lifecycle status may copy the evidence argument into status_reason. The
// evidence reference belongs in diff_evidence; status_reason states why.
func TestAppleCVEStatusContextForMarkNeverEchoesEvidence(t *testing.T) {
	evidence := "work/leads/yield_apple-cve-cve-2026-84530-macos-27-kernel/evidence/miss-review-20260917/attribution_stratification.txt"
	statuses := []string{
		"needs-diff", "diffed", "covered", "dead", "deferred",
		"unmapped", "submitted", "suppressed", "open", "requeued",
	}
	for _, status := range statuses {
		substatus, reason := appleCVEStatusContextForMark(status, evidence)
		if strings.TrimSpace(reason) == "" {
			t.Fatalf("status=%s produced an empty status_reason", status)
		}
		if reason == evidence || strings.Contains(reason, evidence) {
			t.Fatalf("status=%s leaked the evidence path into status_reason: substatus=%q reason=%q", status, substatus, reason)
		}
		if strings.Contains(reason, "work/leads") || strings.Contains(reason, filepath.Base(evidence)) {
			t.Fatalf("status=%s status_reason carries a path fragment: %q", status, reason)
		}
	}
}

// Opposite edge: the evidence-free shapes and the typed lifecycle reasons that
// other gates already key off must not drift.
func TestAppleCVEStatusContextForMarkKeepsTypedLifecycleReasons(t *testing.T) {
	cases := []struct {
		status, evidence, substatus, reason string
	}{
		{"needs-diff", "", "queued-diff", "awaiting variant diff inputs"},
		{"diffed", "e.txt", "needs-triage", "variant diff complete; awaiting exploitability triage"},
		{"covered", "e.txt", "closed", "marked covered"},
		{"dead", "e.txt", "closed", "marked dead"},
		{"deferred", "", "blocked", "deferred pending input/cache"},
		{"unmapped", "e.txt", "needs-map", "component has no concrete target image"},
		{"submitted", "e.txt", "pending", "submitted to Apple"},
		{"suppressed", "e.txt", "closed", "suppressed from queue"},
	}
	for _, tc := range cases {
		substatus, reason := appleCVEStatusContextForMark(tc.status, tc.evidence)
		if substatus != tc.substatus || reason != tc.reason {
			t.Fatalf("status=%s got=(%q,%q) want=(%q,%q)", tc.status, substatus, reason, tc.substatus, tc.reason)
		}
	}
}

// Must-still-fire: the echo predicate only matches a true duplicate, so the
// repair can never drop an evidence reference that diff_evidence does not hold.
func TestAppleCVEStatusReasonEchoesEvidenceOnlyMatchesDuplicates(t *testing.T) {
	path := "work/leads/x/evidence/a.txt"
	if !AppleCVEStatusReasonEchoesEvidence(AppleCVEMatrixRow{StatusReason: path, DiffEvidence: path}) {
		t.Fatal("verbatim duplicate not recognised")
	}
	for _, row := range []AppleCVEMatrixRow{
		{StatusReason: path, DiffEvidence: ""},
		{StatusReason: "", DiffEvidence: path},
		{StatusReason: path, DiffEvidence: "work/leads/x/evidence/b.txt"},
		{StatusReason: "deferred pending input/cache", DiffEvidence: path},
		{},
	} {
		if AppleCVEStatusReasonEchoesEvidence(row) {
			t.Fatalf("non-duplicate row matched: reason=%q evidence=%q", row.StatusReason, row.DiffEvidence)
		}
	}
}

// RED/GREEN end-to-end: a lead marked with evidence and no explicit reason must
// persist a typed reason, and the pre-existing corrupted row must drain through
// the derived-context repair while diff_evidence survives untouched.
func TestMarkLeadTargetsWritesTypedReasonAndRepairDrainsEchoedRows(t *testing.T) {
	dir := t.TempDir()
	store, err := NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	row := AppleCVEMatrixRow{
		CVEID: "CVE-2026-84530", AdvisoryURL: "https://support.apple.com/en-us/example",
		ReleaseName: "macOS Golden Gate 27", Product: "macOS", Version: "27", Component: "Kernel",
		Impact: "An app may be able to cause unexpected system termination", Category: "memory_corruption",
		VulnClass: "out-of-bounds write", Status: "deferred", Priority: 120,
		LeadKey: "apple-cve-cve-2026-84530-macos-27-kernel",
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}

	evidence := "work/leads/yield_apple-cve-cve-2026-84530-macos-27-kernel/evidence/MISS_REVIEW.md"
	if err := store.MarkLeadTargets(ctx, row.LeadKey, "deferred", evidence, nil); err != nil {
		t.Fatal(err)
	}
	got := findRowByLead(t, store, row.LeadKey)
	if got.StatusReason == evidence {
		t.Fatalf("mark persisted the evidence path as status_reason: %q", got.StatusReason)
	}
	if !strings.HasPrefix(got.StatusReason, "deferred pending input/cache") {
		t.Fatalf("status_reason=%q, want typed deferred reason", got.StatusReason)
	}
	if got.DiffEvidence != evidence {
		t.Fatalf("diff_evidence=%q, want %q", got.DiffEvidence, evidence)
	}

	// Seed the legacy corruption directly, then prove the repair drains it.
	if _, err := store.db.ExecContext(ctx,
		`UPDATE apple_cve_matrix SET status_reason=? WHERE lead_key=?`, evidence, row.LeadKey); err != nil {
		t.Fatal(err)
	}
	if !AppleCVEStatusReasonEchoesEvidence(findRowByLead(t, store, row.LeadKey)) {
		t.Fatal("seeded row is not recognised as echoed")
	}
	repaired, err := store.RepairStaleTaxonomySubstatus(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(repaired) != 1 {
		t.Fatalf("repaired %d rows, want 1", len(repaired))
	}
	fixed := findRowByLead(t, store, row.LeadKey)
	if AppleCVEStatusReasonEchoesEvidence(fixed) {
		t.Fatalf("repair left the echo in place: %q", fixed.StatusReason)
	}
	if fixed.DiffEvidence != evidence {
		t.Fatalf("repair disturbed diff_evidence: %q", fixed.DiffEvidence)
	}
	// Opposite edge: a repaired matrix is a fixed point, not a churn loop.
	again, err := store.RepairStaleTaxonomySubstatus(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("repair is not idempotent: %d rows on the second sweep", len(again))
	}
}

func findRowByLead(t *testing.T, store *AppleCVEStore, leadKey string) AppleCVEMatrixRow {
	t.Helper()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "all", Status: "all", Limit: 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.LeadKey == leadKey {
			return row
		}
	}
	t.Fatalf("lead %s not found", leadKey)
	return AppleCVEMatrixRow{}
}
