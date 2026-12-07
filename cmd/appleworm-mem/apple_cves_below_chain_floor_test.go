package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// belowFloorRow builds a mapped, high-value needs-diff row on a given release
// line. Same shape as the live rows this park was measured against.
func belowFloorRow(release, version, leadKey string) intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2025-43406",
		AdvisoryURL:     "https://support.apple.com/en-us/000002",
		ReleaseName:     release + " " + version,
		Product:         "macOS",
		Version:         version,
		Component:       "Sandbox",
		Impact:          "An app may be able to break out of its sandbox",
		Category:        "sandbox_escape",
		VulnClass:       "sandbox escape",
		Status:          "needs-diff",
		StatusSubstatus: "missing-version-cache",
		StatusReason:    "blocker=missing input/cache",
		Priority:        85,
		DiffEvidence:    "mapped target /usr/libexec/sandboxd",
		TargetImages:    []string{"/usr/libexec/sandboxd"},
		LeadKey:         leadKey,
	}
}

// RED before the fix: a macOS row older than every release the variant-target
// chain covers had no installer URL to stage, yet stayed at
// needs-diff/missing-version-cache -- the only status the variant-diff yield
// queue admits -- so it re-ranked and burned one lease every pass forever.
func TestAppleCVERepairCacheParksBelowChainFloorRowOutOfNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.5", "build": "25F71"},
	})
	row := belowFloorRow("macOS Sequoia", "15.4", "apple-cve-cve-2025-43406-macos-15-4-sandbox")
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
	if result.Disposition != appleCVEDispositionBelowChainFloor || result.Status != "deferred" {
		t.Fatalf("result=%+v, want below-floor row parked as deferred/%s", result, appleCVEDispositionBelowChainFloor)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "deferred" || got.StatusSubstatus != appleCVESubstatusBelowChainFloor {
		t.Fatalf("stored row=%+v, want typed below-chain-floor park", got)
	}
	// The park must state its own unlock condition, not a bare "blocked".
	for _, want := range []string{"version=15.4", "older than the oldest release", "unlock=", "26.5/25F71..26.6/25G72"} {
		if !strings.Contains(got.StatusReason, want) {
			t.Fatalf("status_reason=%q missing %q", got.StatusReason, want)
		}
	}
	// The mapping artifact must survive the park so re-admission need not redo it.
	if got.DiffEvidence != row.DiffEvidence {
		t.Fatalf("diff_evidence=%q, want the mapping artifact preserved", got.DiffEvidence)
	}
}

// OPPOSITE EDGE (false-park guard): a row absent from the chain but INSIDE the
// covered span is ordinary producer lag -- the producer can still resolve an
// installer for it. Widening the gate from "older than the floor" to "absent from
// the chain" would park the entire stageable backlog; this test fails first.
func TestAppleCVERepairCacheKeepsInSpanUnstagedRowInNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.4", "build": "25E246"},
	})
	// 26.5 sits inside 26.4..26.6 but is absent from the chain: stageable lag.
	row := belowFloorRow("macOS Tahoe", "26.5", "apple-cve-cve-2025-43406-macos-26-5-sandbox")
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
	if result.Disposition == appleCVEDispositionBelowChainFloor {
		t.Fatalf("result=%+v, an in-span unstaged row must never be parked below the floor", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" {
		t.Fatalf("stored row=%+v, want in-span row left in the stageable needs-diff lane", got)
	}
}

// OPPOSITE EDGE: a release NEWER than the whole chain is producer lag on a build
// that just shipped, never a floor problem.
func TestAppleCVERepairCacheKeepsAboveChainRowInNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.5", "build": "25F71"},
	})
	row := belowFloorRow("macOS Tahoe", "27.1", "apple-cve-cve-2025-43406-macos-27-1-sandbox")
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
	if result.Disposition == appleCVEDispositionBelowChainFloor {
		t.Fatalf("result=%+v, a newer-than-chain row is producer lag, not a floor park", result)
	}
}

// OPPOSITE EDGE (wrong version line): Safari carries its own numbering, so its
// versions are numerically far below a macOS chain floor. Measuring them against
// the macOS chain would park every Safari row in one sweep.
func TestAppleCVERepairCacheNeverParksNonMacOSVersionLine(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.5", "build": "25F71"},
	})
	row := belowFloorRow("Safari", "18.5", "apple-cve-cve-2025-43406-safari-18-5-webkit")
	row.Product = "Safari"
	row.ReleaseName = "Safari 18.5"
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
	if result.Disposition == appleCVEDispositionBelowChainFloor {
		t.Fatalf("result=%+v, a non-macOS version line must never be measured against the macOS chain", result)
	}
}

// FAIL OPEN: an unreadable chain manifest is unobservable, never evidence that a
// row is unstageable. Without this guard a host missing the file mass-parks the
// entire matrix in one sweep.
func TestAppleCVERepairCacheBelowFloorFailsOpenWhenChainUnreadable(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(dir, "definitely-absent.json"))
	row := belowFloorRow("macOS Sequoia", "15.4", "apple-cve-cve-2025-43406-macos-15-4-sandbox-failopen")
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
	if result.Disposition == appleCVEDispositionBelowChainFloor {
		t.Fatalf("result=%+v, an unreadable chain manifest must not park any row", result)
	}
}

// PRECEDENCE: a first-of-train row is below the floor too, but it names the more
// specific defect (an N-1 that cannot exist at all). It must keep its own park.
func TestAppleCVERepairCachePrefersPredecessorParkOverFloorPark(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.5", "build": "25F71"},
	})
	row := belowFloorRow("macOS Sequoia", "15", "apple-cve-cve-2025-43406-macos-15-sandbox-precedence")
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
	if result.Disposition != appleCVEDispositionNoSameLinePredecessor {
		t.Fatalf("result=%+v, first-of-train must keep the more specific predecessor park", result)
	}
}

// BUILD-BOUNDED, NOT DEAD: extending the chain downward must re-admit the parked
// row on the next sweep with no manual action. This is the anti-rot guarantee the
// rulebook requires of any deferred verdict.
func TestAppleCVERepairCacheReadmitsBelowFloorRowOnceChainExtends(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.5", "build": "25F71"},
	})
	row := belowFloorRow("macOS Sequoia", "15.4", "apple-cve-cve-2025-43406-macos-15-4-sandbox-readmit")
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
	if parked.StatusSubstatus != appleCVESubstatusBelowChainFloor {
		t.Fatalf("precondition failed: row=%+v not parked", parked)
	}

	// Operator extends the chain down past the row's version.
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "15.3", "build": "24D60"},
	})
	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "needs-diff" {
		t.Fatalf("result=%+v, want parked row re-admitted once the chain covers it", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "missing-version-cache" {
		t.Fatalf("stored row=%+v, want re-admission into the stageable needs-diff lane", got)
	}
}

// The bulk sweep must both COUNT the park in `deferred=` and RE-SCAN an existing
// park every run. A park the sweep cannot see is a park that rots.
func TestAppleCVERepairCacheAllCountsAndRescansBelowFloorPark(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6", "build": "25G72"},
		{"version": "26.5", "build": "25F71"},
	})
	row := belowFloorRow("macOS Sequoia", "15.4", "apple-cve-cve-2025-43406-macos-15-4-sandbox-bulk")
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	first, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if first.Deferred < 1 {
		t.Fatalf("result=%+v, want the deferred counter to report the below-floor park", first)
	}

	// Second sweep: the parked row must still be SCANNED, not invisible.
	second, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if second.Scanned < 1 {
		t.Fatalf("result=%+v, want the parked row re-scanned on the next sweep", second)
	}
}

// Version ordering and floor derivation pinned independently of the DB.
func TestAppleCVEVariantVersionOlderAndChainFloor(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"15.4", "26.3.2", true},
		{"26.3", "26.3.2", true},
		{"26.3.2", "26.3.2", false},
		{"26.4", "26.3.2", false},
		{"27.0", "26.3.2", false},
		{"macOS 14.8.8", "15", true},
		{"26b", "26.3.2", false},
		{"", "26.3.2", false},
		{"26.3.2", "", false},
	} {
		if got := appleCVEVariantVersionOlder(tc.a, tc.b); got != tc.want {
			t.Fatalf("appleCVEVariantVersionOlder(%q,%q)=%v, want %v", tc.a, tc.b, got, tc.want)
		}
	}

	dir := t.TempDir()
	// Deliberately UNSORTED: the floor is derived by comparison, so manifest order
	// cannot silently raise it and mass-park rows.
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.5", "build": "25F71"},
		{"version": "26.6", "build": "25G72"},
		{"version": "26.4", "build": "25E246"},
	})
	floor, ok := appleCVEMacOSVariantChainFloor()
	if !ok || floor != "26.4" {
		t.Fatalf("floor=%q ok=%v, want 26.4 derived by comparison", floor, ok)
	}

	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(dir, "absent.json"))
	if _, ok := appleCVEMacOSVariantChainFloor(); ok {
		t.Fatal("unreadable chain manifest must not resolve a floor")
	}
}
