package intelligence

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

// webKitLegacyThreeImageCarrier is the exact boilerplate every WebKit-family row ingested
// before variantdiff.WebKitFamilyImages was widened still carries. It is spelled here from
// the canonical set's own first three entries rather than hardcoded strings so the fixture
// tracks the source of truth instead of drifting into a second copy of the list.
func webKitLegacyThreeImageCarrier(t *testing.T) []string {
	t.Helper()
	family := variantdiff.WebKitFamilyImages()
	if len(family) < 4 {
		t.Fatalf("canonical WebKit family has %d images; this fixture needs a strict subset to exist", len(family))
	}
	return append([]string(nil), family[:3]...)
}

// TestAppleCVEStoreBackfillWidensNarrowedDerivedCarrier is the failing-first repro for the
// 2026-09-11 miss: the backfill only re-derived an EMPTY carrier, so a row written before the
// component image map was widened kept its pre-widening scope forever and was diffed against
// images that structurally cannot contain its fix. Measured impact at filing: 15 of 20
// WebKit-family leads carried the 3-image boilerplate, including the WebRTC rows whose fix
// (CVE-2026-28979) lives in libwebrtc.dylib, a standalone DSC image that does not link into
// WebCore.
func TestAppleCVEStoreBackfillWidensNarrowedDerivedCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	narrowed := webKitLegacyThreeImageCarrier(t)
	row := AppleCVEMatrixRow{
		CVEID:        "CVE-2026-43717",
		AdvisoryURL:  "https://support.apple.com/en-us/128067",
		ReleaseName:  "macOS Tahoe 26.6",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "WebRTC",
		Impact:       "Processing maliciously crafted web content may lead to an unexpected Safari crash.",
		Description:  "A memory corruption issue was addressed with improved bounds checking.",
		TargetImages: narrowed,
		Status:       "needs-diff",
		LeadKey:      "apple-cve-cve-2026-43717-macos-26-6-webrtc",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one WebRTC row", rows)
	}
	want := TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description)
	if len(want) <= len(narrowed) {
		t.Fatalf("component mapper derived %d images; the fixture is not a strict subset", len(want))
	}
	if !reflect.DeepEqual(rows[0].TargetImages, want) {
		t.Fatalf("target_images=%+v, want widened %+v", rows[0].TargetImages, want)
	}
}

// Opposite edge 1: an exercised carrier is evidence, not a guess. A diffed row and a row with a
// nonzero last-diffed timestamp must keep the scope they were actually run against, otherwise the
// widen would silently invalidate a completed diff's provenance.
func TestAppleCVENarrowedDerivedCarrierPreservesExercisedRows(t *testing.T) {
	narrowed := webKitLegacyThreeImageCarrier(t)
	base := AppleCVEMatrixRow{
		Component:    "WebKit",
		Impact:       "Processing maliciously crafted web content may lead to an unexpected Safari crash.",
		TargetImages: narrowed,
	}
	diffed := base
	diffed.Status = "diffed"
	if appleCVENarrowedDerivedCarrier(diffed) {
		t.Fatal("a diffed carrier was exercised against a real image pair and must not be widened")
	}
	exercised := base
	exercised.Status = "needs-diff"
	exercised.LastDiffed = "2026-09-01T00:00:00Z"
	if appleCVENarrowedDerivedCarrier(exercised) {
		t.Fatal("a carrier with a nonzero last_diffed must not be widened")
	}
	for _, status := range []string{"covered", "dead", "submitted", "suppressed", "rejected", "neg"} {
		terminal := base
		terminal.Status = status
		if appleCVENarrowedDerivedCarrier(terminal) {
			t.Fatalf("terminal status %q is part of a closed verdict and must not be widened", status)
		}
	}
}

// Opposite edge 2: a curated carrier the component mapper cannot derive is real evidence an
// operator or hunter wrote. One unsupported image must abort the widen for the whole row, so an
// operator narrowing via `apple-cves mark -target-images` is never widened out from under them.
func TestAppleCVENarrowedDerivedCarrierPreservesCuratedCarrier(t *testing.T) {
	curated := append(webKitLegacyThreeImageCarrier(t), "/usr/libexec/timed")
	row := AppleCVEMatrixRow{
		Component:    "WebKit",
		Impact:       "Processing maliciously crafted web content may lead to an unexpected Safari crash.",
		TargetImages: curated,
		Status:       "needs-diff",
	}
	if appleCVENarrowedDerivedCarrier(row) {
		t.Fatal("a carrier holding an image the mapper cannot produce is curated evidence and must not be widened")
	}
}

// Opposite edge 3: a row already carrying exactly the derived set must not be rewritten. A
// predicate that fired on equality would churn every row on every backfill and would keep
// resetting needs-diff status for no reason.
func TestAppleCVENarrowedDerivedCarrierIgnoresExactAndEmptyCarriers(t *testing.T) {
	const impact = "Processing maliciously crafted web content may lead to an unexpected Safari crash."
	exact := AppleCVEMatrixRow{
		Component:    "WebKit",
		Impact:       impact,
		TargetImages: TargetImagesForAppleComponent("WebKit", impact+" "),
		Status:       "needs-diff",
	}
	if len(exact.TargetImages) == 0 {
		t.Fatal("WebKit component mapper produced no carrier; fixture is invalid")
	}
	if appleCVENarrowedDerivedCarrier(exact) {
		t.Fatal("a carrier equal to the derived set must not be re-derived")
	}
	empty := exact
	empty.TargetImages = nil
	if appleCVENarrowedDerivedCarrier(empty) {
		t.Fatal("an empty carrier is handled by the existing fill path, not the widen path")
	}
	unmapped := AppleCVEMatrixRow{
		Component:    "UnmappedParser",
		Impact:       "Unexpected process crash",
		TargetImages: []string{"/usr/libexec/timed"},
		Status:       "needs-diff",
	}
	if appleCVENarrowedDerivedCarrier(unmapped) {
		t.Fatal("a component the mapper cannot map at all must not have its carrier cleared")
	}
}
