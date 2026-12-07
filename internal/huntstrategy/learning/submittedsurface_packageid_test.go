package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSubmittedSurfaceMatchesPackageIDAgainstLead(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	defer SetDataRoot("data/learning")

	ledger := StandingProtectionLedger{
		Version: 1,
		Kind:    "submitted-surfaces",
		Entries: []StandingProtectionEntry{{
			Token:     "appleraid lvg volume array sipon uid501",
			PackageID: "1788888087-AppleRAID-lvg-volume-array-sipon-uid501",
			Reason:    "auto-recorded PACKAGE_STATUS.status=sent for exact package identity",
		}},
	}
	raw, err := json.Marshal(ledger)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(root), "submitted_surfaces.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	refire := AttemptResult{
		Surface: "AppleRAID",
		Outcome: "crashed",
		Lead:    "1788888087-appleraid-lvg-volume-array-sipon-uid501",
	}
	if !IsSubmittedSurface(refire) {
		t.Fatalf("submitted package_id must suppress exact package lead refire")
	}
	sibling := AttemptResult{
		Surface: "AppleRAID",
		Outcome: "crashed",
		Lead:    "1788888087-appleraid-different-primitive",
	}
	if IsSubmittedSurface(sibling) {
		t.Fatalf("package_id match must not blanket-suppress same-surface sibling")
	}
}

func TestIgnoredAuditAutoResolutionMatchesSubmittedPackageID(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	defer SetDataRoot("data/learning")

	ledger := StandingProtectionLedger{
		Version: 1,
		Kind:    "submitted-surfaces",
		Entries: []StandingProtectionEntry{{
			Token:     "appleraid lvg volume array sipon uid501",
			PackageID: "1788888087-AppleRAID-lvg-volume-array-sipon-uid501",
			Reason:    "auto-recorded PACKAGE_STATUS.status=sent for exact package identity",
		}},
	}
	raw, err := json.Marshal(ledger)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(root), "submitted_surfaces.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	evidence := filepath.Join(root, "appleraid.panic")
	if err := os.WriteFile(evidence, []byte("panic in com.apple.driver.AppleRAID\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordIgnoredSubmission(AttemptResult{
		Surface:  "AppleRAID",
		Outcome:  "crashed",
		Lead:     "1788888087-appleraid-lvg-volume-array-sipon-uid501",
		Evidence: evidence,
		FAR:      "0xfffffe3065d90000",
		Note:     "stale judgement predates submitted package projection",
	}, "no runtime artifact: crash lacks persisted distinct-victim crash artifact")

	before := AuditIgnoredSubmissions(10)
	if before.Suspicious != 1 {
		t.Fatalf("before reconcile suspicious=%d rows=%+v", before.Suspicious, before.Rows)
	}
	resolved, err := ReconcileIgnoredAuditAutoResolutions(10)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != 1 {
		t.Fatalf("want one package-id auto-resolution, got %d", resolved)
	}
	after := AuditIgnoredSubmissions(10)
	if after.Suspicious != 0 || after.Resolved != 1 {
		t.Fatalf("after reconcile suspicious/resolved=%d/%d rows=%+v", after.Suspicious, after.Resolved, after.Rows)
	}
}
