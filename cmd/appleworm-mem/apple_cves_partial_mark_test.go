package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// The CVE-2026-64783 row: mapped to JavaScriptCore by an evidence scrape, while
// the CVE is in WebCore. Correcting it exposed three mark defects at once, two
// of which silently destroyed or discarded structured state with exit 0.
func partialMarkFixtureRow(lead string) intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-64783",
		AdvisoryURL:  "https://support.apple.com/en-us/128100",
		ReleaseName:  "Safari 26.6",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "WebKit",
		Category:     "memory-corruption",
		Status:       "needs-diff",
		Priority:     90,
		TargetImages: []string{"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore"},
		LeadKey:      lead,
	}
}

const (
	partialMarkWebCoreImage = "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore"
	partialMarkEvidence     = "TARGET_IMAGES: " + partialMarkWebCoreImage + "\nDataListButtonElement owner UAF; fix present on shipping 26A5425a"
)

func openPartialMarkStore(t *testing.T, dir string) *intelligence.AppleCVEStore {
	t.Helper()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// Defect 2 (data loss): a -target-images mark legitimately omits -evidence, and
// the write path then persisted the empty string over an 1882-character
// diff_evidence with exit 0 and no warning. Skipping the VALIDATION of an absent
// field must not mean WRITING the absent field.
func TestAppleCVEMarkDoesNotBlankEvidenceItDidNotName(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2026-64783-macos-26-6-webkit"
	seedAppleCVERow(t, dir, partialMarkFixtureRow(lead))
	store := openPartialMarkStore(t, dir)
	ctx := context.Background()

	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, lead, "needs-diff", partialMarkEvidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatal(err)
	}
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, lead, "needs-diff", "", appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone, partialMarkWebCoreImage); err != nil {
		t.Fatal(err)
	}

	row, err := appleCVEFindLeadRow(ctx, store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.DiffEvidence != partialMarkEvidence {
		t.Fatalf("a partial mark blanked evidence it did not name: %q", row.DiffEvidence)
	}
	if len(row.TargetImages) != 1 || row.TargetImages[0] != partialMarkWebCoreImage {
		t.Fatalf("typed target images not persisted: %#v", row.TargetImages)
	}
}

// Opposite edge: preserving an OMITTED column must not freeze a NAMED one. A
// mark that states new evidence still replaces the stored value.
func TestAppleCVEMarkNamedEvidenceStillReplaces(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2026-64783-macos-26-6-webkit"
	seedAppleCVERow(t, dir, partialMarkFixtureRow(lead))
	store := openPartialMarkStore(t, dir)
	ctx := context.Background()

	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, lead, "needs-diff", partialMarkEvidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatal(err)
	}
	replacement := partialMarkEvidence + "\nre-derived against 25F84__25G72 arm64e"
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, lead, "needs-diff", replacement, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatal(err)
	}

	row, err := appleCVEFindLeadRow(ctx, store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.DiffEvidence != replacement {
		t.Fatalf("a named evidence column must be replaced, got %q", row.DiffEvidence)
	}
}

// Defect 3: image scope is a factual property of the CVE, not of triage state.
// The terminal path propagates through store.Mark, which has no target-images
// column, so before this there was NO command that could correct a wrong image
// on a covered row.
func TestAppleCVEMarkCoveredPersistsTypedTargetImages(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2026-64783-macos-26-6-webkit"
	seedAppleCVERow(t, dir, partialMarkFixtureRow(lead))
	store := openPartialMarkStore(t, dir)
	ctx := context.Background()

	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, lead, "covered", partialMarkEvidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone, partialMarkWebCoreImage); err != nil {
		t.Fatal(err)
	}

	row, err := appleCVEFindLeadRow(ctx, store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "covered" {
		t.Fatalf("status=%q, want covered", row.Status)
	}
	if len(row.TargetImages) != 1 || row.TargetImages[0] != partialMarkWebCoreImage {
		t.Fatalf("a covered row must accept a corrected typed mapping, got %#v", row.TargetImages)
	}
}

// Defect 1: the -cve selector cannot persist a per-row mapping, so accepting
// -target-images there printed "marked status=covered" and exited 0 while the
// authoritative field was dropped on the floor. A refusal is the only honest
// outcome; a silent success is the worst of the three options.
func TestAppleCVETargetImageSelectorRefusesCVEOnlyMark(t *testing.T) {
	if err := validateAppleCVETargetImageSelector("", []string{partialMarkWebCoreImage}); err == nil {
		t.Fatal("-target-images without -lead must be refused, not silently discarded")
	}
	// Opposite edges: the lead path still accepts a typed mapping, and a mark that
	// states no mapping at all is unaffected.
	if err := validateAppleCVETargetImageSelector("apple-cve-cve-2026-64783-macos-26-6-webkit", []string{partialMarkWebCoreImage}); err != nil {
		t.Fatalf("the -lead path must accept a typed mapping: %v", err)
	}
	if err := validateAppleCVETargetImageSelector("", nil); err != nil {
		t.Fatalf("a mark without -target-images must be unaffected: %v", err)
	}
}
