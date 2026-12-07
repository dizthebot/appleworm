package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// writeVariantChainFixture stages a typed macOS variant chain so these tests
// never depend on the live data/intel manifest.
func writeVariantChainFixture(t *testing.T, dir string, entries []map[string]string) string {
	t.Helper()
	path := filepath.Join(dir, "macos_variant_targets.json")
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", path)
	return path
}

func noSameLineRow(version, leadKey string) intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2025-43369",
		AdvisoryURL:     "https://support.apple.com/en-us/000001",
		ReleaseName:     "macOS Tahoe " + version,
		Product:         "macOS",
		Version:         version,
		Component:       "SharedFileList",
		Impact:          "An app may be able to break out of its sandbox",
		Category:        "sandbox_escape",
		VulnClass:       "sandbox escape",
		Status:          "needs-diff",
		StatusSubstatus: "missing-version-cache",
		StatusReason:    "blocker=missing input/cache",
		Priority:        85,
		DiffEvidence:    "mapped target /System/Library/CoreServices/sharedfilelistd",
		TargetImages:    []string{"/System/Library/CoreServices/sharedfilelistd"},
		LeadKey:         leadKey,
	}
}

// RED before the fix: a first-of-train row re-served needs-diff forever, burning
// one lease per pass. It must now park OUT of the only status the queue admits.
func TestAppleCVERepairCacheParksFirstOfTrainRowOutOfNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.0", "build": "25A354"},
	})
	row := noSameLineRow("26", "apple-cve-cve-2025-43369-macos-26-sharedfilelist")
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition != appleCVEDispositionNoSameLinePredecessor || result.Status != "deferred" {
		t.Fatalf("result=%+v, want first-of-train row parked as deferred/%s", result, appleCVEDispositionNoSameLinePredecessor)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "deferred" || got.StatusSubstatus != appleCVESubstatusNoSameLinePredecessor {
		t.Fatalf("stored row=%+v, want typed no-same-line-predecessor park", got)
	}
	// The park must state its own unlock condition, not a bare "blocked".
	for _, want := range []string{"version=26", "first release of its train", "unlock=", "26.0/25A354..26.0/25A354"} {
		if !strings.Contains(got.StatusReason, want) {
			t.Fatalf("status_reason=%q missing %q", got.StatusReason, want)
		}
	}
}

// A train-only advisory version ("27") must use the typed pair derivation for
// the matching dotted release line ("27.0").  The old same-line-only gate
// parked exactly these rows even when public beta/GM pairs were in the chain.
func TestAppleCVERepairCacheKeepsTrainOnlyRowWhenTypedPairsExist(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "27.0", "build": "26A428"},
		{"version": "27.0", "build": "26A5425a"},
	})
	row := noSameLineRow("27", "apple-cve-cve-2026-65381-macos-27-amfi")
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition == appleCVEDispositionNoSameLinePredecessor {
		t.Fatalf("result=%+v, typed 27.0 pair makes train-only version 27 stageable", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" {
		t.Fatalf("stored row=%+v, want train-only row retained in needs-diff", got)
	}
}

// OPPOSITE EDGE: a dotted version always HAS a same-line predecessor, even when
// that predecessor is merely unstaged. Those rows must stay in the ordinary
// stageable needs-diff lane so the producer keeps servicing them. This is the
// test that fails if the gate is widened to "absent from the chain".
func TestAppleCVERepairCacheKeepsDottedVersionRowInStageableNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	// The chain reaches down past Sonoma, so 14.8.8 is inside the covered span:
	// absent from the chain, yet still stageable. Keeping the row above the floor
	// isolates this test to the predecessor gate it was written to pin.
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "14.8.7", "build": "23J98"},
	})
	// 14.8.8 is absent from the chain, but Sonoma 14.8.7 exists and is stageable.
	row := noSameLineRow("14.8.8", "apple-cve-cve-2025-43369-macos-14-8-8-sharedfilelist")
	row.ReleaseName = "macOS Sonoma 14.8.8"
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition == appleCVEDispositionNoSameLinePredecessor {
		t.Fatalf("result=%+v, dotted stageable version must never be parked as no-same-line-predecessor", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" {
		t.Fatalf("stored row=%+v, want dotted version left in the stageable needs-diff lane", got)
	}
}

// FAIL OPEN: an unreadable chain manifest is unobservable, never evidence that a
// row is undiffable. Without this guard a host missing the file would mass-park
// the whole matrix in one sweep.
func TestAppleCVERepairCacheFailsOpenWhenVariantChainUnreadable(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(dir, "definitely-absent.json"))
	row := noSameLineRow("26", "apple-cve-cve-2025-43369-macos-26-sharedfilelist-failopen")
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition == appleCVEDispositionNoSameLinePredecessor {
		t.Fatalf("result=%+v, unreadable chain manifest must not park any row", result)
	}
}

// BUILD-BOUNDED, NOT DEAD: the moment the producer stages a same-line
// predecessor, a parked row must return to the stageable lane on its own. This
// is the anti-rot guarantee the rulebook requires of any deferred verdict.
func TestAppleCVERepairCacheReadmitsParkedRowOncePredecessorStaged(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.0", "build": "25A354"},
	})
	row := noSameLineRow("26", "apple-cve-cve-2025-43369-macos-26-sharedfilelist-readmit")
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey); err != nil {
		t.Fatal(err)
	}
	parked, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if parked.StatusSubstatus != appleCVESubstatusNoSameLinePredecessor {
		t.Fatalf("precondition failed: row=%+v not parked", parked)
	}

	// Producer stages a same-line predecessor for the train.
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.0", "build": "25A354"},
		{"version": "26.0", "build": "25A300"},
	})
	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "needs-diff" {
		t.Fatalf("result=%+v, want parked row re-admitted once a predecessor exists", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "missing-version-cache" {
		t.Fatalf("stored row=%+v, want re-admission into the stageable needs-diff lane", got)
	}
}

// The `deferred=` counter printed by `repair-cache -all` was structurally dead:
// no disposition ever incremented it, so it read 0 on every run while rows
// rotted. It must now be a real oracle for this park.
func TestAppleCVERepairCacheAllReportsParkedRowsInDeferredCounter(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	// A single-entry train: the row is first-of-train, so no pre-release N-1 seed
	// exists, and the train holds no consecutive build pair either -> genuinely
	// underivable, which is exactly the park this counter must report.
	//
	// This fixture used to list two builds (26.6/25G72, 26.5/25F71) and relied on
	// the MISSING train fallback: appleCVEVariantReleaseLineIndexes then matched
	// no entry for "26", so the row always parked. Now that train-only versions
	// correctly adopt their train, two builds would derive a real 26.5->26.6 pair
	// and the row would rightly stay stageable -- covered separately by
	// TestAppleCVERepairCacheKeepsTrainOnlyRowWhenTypedPairsExist.
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
	})
	parkRow := noSameLineRow("26", "apple-cve-cve-2025-43369-macos-26-sharedfilelist-bulk")
	seedAppleCVERow(t, dir, parkRow)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deferred < 1 {
		t.Fatalf("result=%+v, want the deferred counter to report the parked row", result)
	}
}

// Version-shape unit edges, so the derivation is pinned independently of the DB.
func TestAppleCVEVariantFirstOfTrainVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"26", true},
		{"15", true},
		{"macOS 26", true},
		{"26.0", false},
		{"26.4", false},
		{"14.8.8", false},
		{"", false},
		{"26b", false},
	} {
		if got := appleCVEVariantFirstOfTrainVersion(tc.version); got != tc.want {
			t.Fatalf("appleCVEVariantFirstOfTrainVersion(%q)=%v, want %v", tc.version, got, tc.want)
		}
	}
}
