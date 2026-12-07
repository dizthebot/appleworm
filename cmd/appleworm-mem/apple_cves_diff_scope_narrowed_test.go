package main

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

const narrowedScopeImpact = "Processing maliciously crafted web content may lead to an unexpected Safari crash."

// narrowedWebKitRow builds a `diffed` WebKit row certified against the 3-image boilerplate
// every WebKit-family row ingested before variantdiff.WebKitFamilyImages was widened still
// carries. The subset is taken from the canonical set itself, so the fixture tracks the
// source of truth rather than becoming a second hardcoded copy of the list.
func narrowedWebKitRow(t *testing.T) intelligence.AppleCVEMatrixRow {
	t.Helper()
	family := variantdiff.WebKitFamilyImages()
	if len(family) < 4 {
		t.Fatalf("canonical WebKit family has %d images; this fixture needs a strict subset to exist", len(family))
	}
	return intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-43676-macos-26-5-2-webkit",
		CVEID:        "CVE-2026-43676",
		Product:      "macOS",
		Version:      "26.5.2",
		Component:    "WebKit",
		Impact:       narrowedScopeImpact,
		AdvisoryURL:  "https://support.apple.com/en-us/125110",
		Status:       "diffed",
		DiffEvidence: "work/variant-diff/leads/25F80__25F84__arm64e__75e7be9f.json: 0 leads in the scoped WebKit images",
		TargetImages: append([]string(nil), family[:3]...),
	}
}

// TestAuditFlagsNarrowedDiffScope is the failing-first repro for the second half of the
// 2026-09-11 miss. The backfill widen only protects UNEXERCISED rows, because rewriting the
// scope of a completed run would destroy that run's provenance. The completed run is exactly
// the problem: a row diffed against 3 WebKit-family images reports a clean-looking lead set
// for a fix that lives in libANGLE-shared.dylib, libwebrtc.dylib, WebKitLegacy, or WebGPU --
// images the diff never opened. CVE-2026-43676 (bz317231) is the concrete instance: its
// hypothesised ANGLE roll-up was searched in WebCore, which cannot contain rx::ContextMtl.
func TestAuditFlagsNarrowedDiffScope(t *testing.T) {
	row := narrowedWebKitRow(t)
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row})
	if audit.UncertifiedDiffs != 1 {
		t.Fatalf("uncertified_diffs=%d, want 1; a diffed row certified against a strict subset of its derived image set is a silent false negative (issues=%+v)", audit.UncertifiedDiffs, audit.Issues)
	}
	var detail string
	for _, issue := range audit.Issues {
		if issue.Kind == "uncertified-diff" {
			detail = issue.Detail
		}
	}
	if !strings.HasPrefix(detail, appleCVEDiffCertificationKindScopeNarrowed+":") {
		t.Fatalf("issue detail %q must carry the typed %q kind so gates key off the enum, not prose", detail, appleCVEDiffCertificationKindScopeNarrowed)
	}
	for _, want := range []string{"libANGLE-shared.dylib", "libwebrtc.dylib"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("issue detail %q must name the concrete images the certification never opened (missing %q)", detail, want)
		}
	}
}

// The repair must re-queue the row against the CORRECTED scope. Re-queuing against the same
// too-small image set would reproduce the identical false negative on the next run.
func TestFixUncertifiedDiffsWidensNarrowedScope(t *testing.T) {
	dir := t.TempDir()
	row := narrowedWebKitRow(t)
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rows := []intelligence.AppleCVEMatrixRow{row}
	fixed, err := fixAppleCVEUncertifiedDiffs(context.Background(), store, rows, auditAppleCVERows(rows))
	if err != nil {
		t.Fatal(err)
	}
	if fixed != 1 {
		t.Fatalf("fixed=%d, want 1", fixed)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "queued-diff" {
		t.Fatalf("stored row status=%q substatus=%q, want needs-diff/queued-diff", got.Status, got.StatusSubstatus)
	}
	want := intelligence.TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description)
	if !reflect.DeepEqual(got.TargetImages, want) {
		t.Fatalf("target_images=%v, want the widened derived set %v; re-queuing the narrowed scope reproduces the same false negative", got.TargetImages, want)
	}
	if got.DiffEvidence != row.DiffEvidence {
		t.Fatalf("diff_evidence=%q, want the prior artifact preserved as provenance", got.DiffEvidence)
	}
}

// Opposite edge 1: a certification that already covers the whole derived set is a real clean
// negative and must stay diffed. A predicate that fired on equality would re-queue the entire
// diffed backlog on every audit.
func TestAuditKeepsFullScopeCertification(t *testing.T) {
	row := narrowedWebKitRow(t)
	row.TargetImages = intelligence.TargetImagesForAppleComponent(row.Component, row.Impact+" ")
	if len(row.TargetImages) == 0 {
		t.Fatal("WebKit component mapper produced no carrier; fixture is invalid")
	}
	if _, narrowed := appleCVENarrowedDiffScope(row); narrowed {
		t.Fatal("a certification covering the whole derived set is a clean negative and must not be re-queued")
	}
	if audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); audit.UncertifiedDiffs != 0 {
		t.Fatalf("uncertified_diffs=%d, want 0 for a full-scope certification (issues=%+v)", audit.UncertifiedDiffs, audit.Issues)
	}
}

// Opposite edge 2: a carrier holding an image the component mapper cannot derive was curated
// from real evidence (an operator `apple-cves mark -target-images`, a hunter-found binary).
// One such image aborts the widen for the whole row, so the repair never overwrites a
// deliberate narrowing.
func TestAuditKeepsCuratedAndUnmappedCertifications(t *testing.T) {
	curated := narrowedWebKitRow(t)
	curated.TargetImages = append(curated.TargetImages, "/usr/libexec/timed")
	if _, narrowed := appleCVENarrowedDiffScope(curated); narrowed {
		t.Fatal("a curated carrier holding an image the mapper cannot produce must not be widened")
	}
	unmapped := curated
	unmapped.Component = "UnmappedParser"
	unmapped.Impact = "Unexpected process crash"
	unmapped.TargetImages = []string{"/usr/libexec/timed"}
	if _, narrowed := appleCVENarrowedDiffScope(unmapped); narrowed {
		t.Fatal("a component the mapper cannot map at all must not have its certification re-queued")
	}
	empty := curated
	empty.TargetImages = nil
	if _, narrowed := appleCVENarrowedDiffScope(empty); narrowed {
		t.Fatal("an empty carrier carries no scope claim to invalidate")
	}
}

// Opposite edge 3: the scope check is scoped to `diffed` certifications. A needs-diff row's
// carrier is repaired by the store backfill, not by re-queuing something already queued.
func TestNarrowedScopeOnlyInvalidatesDiffedRows(t *testing.T) {
	row := narrowedWebKitRow(t)
	row.Status = "needs-diff"
	if audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); audit.UncertifiedDiffs != 0 {
		t.Fatalf("uncertified_diffs=%d, want 0; a needs-diff row is already queued (issues=%+v)", audit.UncertifiedDiffs, audit.Issues)
	}
}
