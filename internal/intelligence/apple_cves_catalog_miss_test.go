package intelligence

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// TestAppleCVEStoreCatalogMissMarkAndClear pins the variant-demand stage
// contract: a build absent from every Apple source parks its lead rows as
// deferred/blocked with the typed catalog-miss blocker, and re-admission of
// the build reactivates exactly those rows without clobbering target images
// or last_diffed. Rows parked for a different reason must not be cleared.
func TestAppleCVEStoreCatalogMissMarkAndClear(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	base := AppleCVEMatrixRow{
		CVEID:        "CVE-2026-99001",
		AdvisoryURL:  "https://support.apple.com/macos",
		ReleaseName:  "macOS Tahoe 26.7",
		Product:      "macOS",
		Version:      "26.7",
		Component:    "WebKit",
		Category:     "memory_corruption",
		VulnClass:    "memory safety",
		Status:       "needs-diff",
		Priority:     100,
		LeadKey:      "apple-cve-cve-2026-99001-macos-26-7-webkit",
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
		LastDiffed:   "2026-10-01T00:00:00Z",
	}
	if err := store.UpsertMatrixRow(ctx, base); err != nil {
		t.Fatal(err)
	}

	// Empty lead key is rejected, not a silent no-op.
	if err := store.MarkLeadCatalogMiss(ctx, "", "evidence"); err == nil {
		t.Fatal("MarkLeadCatalogMiss accepted empty lead key")
	}

	// Mark: row parks as deferred/blocked with the typed blocker, preserving
	// target images and last_diffed.
	if err := store.MarkLeadCatalogMiss(ctx, base.LeadKey, "Apple does not serve 26.7 (25G229)"); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d want 1", len(rows))
	}
	got := rows[0]
	if got.Status != "deferred" || got.StatusSubstatus != "blocked" {
		t.Fatalf("mark status=%q/%q want deferred/blocked", got.Status, got.StatusSubstatus)
	}
	if got.DiffBlockerCode != AppleCVEBlockerCatalogMiss {
		t.Fatalf("mark blocker=%q want %q", got.DiffBlockerCode, AppleCVEBlockerCatalogMiss)
	}
	if len(got.TargetImages) != 1 || got.TargetImages[0] != base.TargetImages[0] {
		t.Fatalf("mark clobbered target images: %+v", got.TargetImages)
	}
	if got.LastDiffed != base.LastDiffed {
		t.Fatalf("mark clobbered last_diffed: %q", got.LastDiffed)
	}

	// Unknown lead key is an error, not a silent no-op.
	if err := store.MarkLeadCatalogMiss(ctx, "apple-cve-cve-0000-00000-none", "evidence"); err == nil {
		t.Fatal("MarkLeadCatalogMiss accepted unknown lead key")
	}

	// Clear: row reactivates to needs-diff/missing-version-cache with blocker none.
	if err := store.ClearLeadCatalogMiss(ctx, base.LeadKey, "Apple now serves 26.7 (25G229)"); err != nil {
		t.Fatal(err)
	}
	rows, err = store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got = rows[0]
	if got.Status != "needs-diff" || got.StatusSubstatus != "missing-version-cache" {
		t.Fatalf("clear status=%q/%q want needs-diff/missing-version-cache", got.Status, got.StatusSubstatus)
	}
	if got.DiffBlockerCode != AppleCVEBlockerNone {
		t.Fatalf("clear blocker=%q want %q", got.DiffBlockerCode, AppleCVEBlockerNone)
	}
	if len(got.TargetImages) != 1 || got.TargetImages[0] != base.TargetImages[0] {
		t.Fatalf("clear clobbered target images: %+v", got.TargetImages)
	}

	// Adversarial: a row parked for a DIFFERENT blocker must not be cleared.
	other := base
	other.CVEID = "CVE-2026-99002"
	other.LeadKey = "apple-cve-cve-2026-99002-macos-26-7-webkit"
	if err := store.UpsertMatrixRow(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkLeadCatalogMiss(ctx, other.LeadKey, "parked"); err != nil {
		t.Fatal(err)
	}
	// Re-park it under a different blocker code directly.
	if _, err := store.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET diff_blocker_code=? WHERE lead_key=?`, AppleCVEBlockerMissingPair, other.LeadKey); err != nil {
		t.Fatal(err)
	}
	if err := store.ClearLeadCatalogMiss(ctx, other.LeadKey, "must not clear"); err != nil {
		t.Fatal(err)
	}
	rows, err = store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.LeadKey != other.LeadKey {
			continue
		}
		if row.Status != "deferred" || row.DiffBlockerCode != AppleCVEBlockerMissingPair {
			t.Fatalf("clear touched foreign blocker row: status=%q blocker=%q", row.Status, row.DiffBlockerCode)
		}
		if !strings.Contains(row.DiffEvidence, "parked") {
			t.Fatalf("clear rewrote foreign evidence: %q", row.DiffEvidence)
		}
	}
}
