package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// stageVariantCache writes the staged dyld cache the variant-diff command
// requires for one build side, so these tests never touch the live workdir.
func stageVariantCache(t *testing.T, workDir, side, build string) string {
	t.Helper()
	path := filepath.Join(workDir, side, build+"__MacOS", "dyld_shared_cache_arm64e")
	writeTestFile(t, path, side+" cache "+build)
	return path
}

// variantPairRow builds one advisory row. The advisory URL is derived from the
// product because Apple publishes the macOS and Safari halves of the same CVE in
// SEPARATE advisories (measured: CVE-2026-64715 is 148281 for macOS 26.6.2 and
// 148286 for Safari 26.6.1), and the matrix upsert keys on that URL. Sharing one
// URL would collapse the sibling pair into a single row and make the carrier
// lookup untestable.
func variantPairRow(product, version, leadKey string) intelligence.AppleCVEMatrixRow {
	advisory := "https://support.apple.com/en-us/148281"
	if !strings.EqualFold(product, "macOS") {
		advisory = "https://support.apple.com/en-us/148286"
	}
	return intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-64715",
		AdvisoryURL:  advisory,
		ReleaseName:  product + " " + version,
		Product:      product,
		Version:      version,
		Component:    "WebKit",
		Impact:       "Processing maliciously crafted web content may lead to memory corruption",
		Category:     "memory_corruption",
		VulnClass:    "memory corruption",
		Status:       "needs-diff",
		Priority:     95,
		LeadKey:      leadKey,
		TargetImages: []string{"/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore"},
	}
}

// RED before the fix: a Safari row's VERSION is a Safari version, but the pair
// resolver looked it up in the macOS variant manifest. Safari and macOS version
// numbers collide, so the lookup silently succeeded against an unrelated macOS
// release and emitted -old 26.6/25G72 -new 26.6.1/25G76 for a CVE whose real
// Tahoe carrier is 26.6.2/25G83. The emitted pair is byte-identical across its
// two caches, so the diff writes an EMPTY lead file that is indistinguishable
// from "no change found" -- a silent false negative on 155 live rows.
func TestAppleCVEVariantDiffResolvesCarrierFromMacOSSiblingRow(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	setYieldNextFixtureEnv(t, dir)
	workDir := filepath.Join(dir, "variant-diff")
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6.2", "build": "25G83"},
		{"version": "26.6.1", "build": "25G76"},
		{"version": "26.6", "build": "25G72"},
	})
	// Both the WRONG pair (25G72->25G76) and the RIGHT pair (25G76->25G83) are
	// staged, so this test can only pass by choosing the carrier, never by
	// falling through on a missing cache.
	stageVariantCache(t, workDir, "old", "25G72")
	stageVariantCache(t, workDir, "old", "25G76")
	stageVariantCache(t, workDir, "new", "25G76")
	stageVariantCache(t, workDir, "new", "25G83")

	// The macOS sibling carries the real carrier version for this CVE.
	seedAppleCVERow(t, dir, variantPairRow("macOS", "26.6.2", "apple-cve-cve-2026-64715-macos-26-6-2-webkit"))
	safari := variantPairRow("Safari", "26.6.1", "apple-cve-cve-2026-64715-safari-26-6-1-webkit")
	seedAppleCVERow(t, dir, safari)

	item := yieldNextItemForAppleCVE(safari, "variant-diff")
	intent := item.ExecutionIntent
	if intent == nil || intent.AppleCVEVariantDiff == nil {
		t.Fatalf("Safari row missing typed variant-diff intent: %+v", item)
	}
	diff := intent.AppleCVEVariantDiff
	if diff.OldVersion != "26.6.1" || diff.OldBuild != "25G76" || diff.NewVersion != "26.6.2" || diff.NewBuild != "25G83" {
		t.Fatalf("Safari row must diff its macOS CARRIER pair, got intent=%+v", diff)
	}
	// The bogus same-version-collision pair must be gone entirely.
	if diff.OldBuild == "25G72" && diff.NewBuild == "25G76" {
		t.Fatalf("Safari row still emits the version-collision pair: %+v", diff)
	}
}

// OPPOSITE EDGE: a real macOS row must keep using its OWN version. This is the
// test that fails if the carrier lookup is applied to every row instead of only
// to rows whose version is not on the macOS release line.
func TestAppleCVEVariantDiffKeepsMacOSRowOwnVersion(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	setYieldNextFixtureEnv(t, dir)
	workDir := filepath.Join(dir, "variant-diff")
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6.2", "build": "25G83"},
		{"version": "26.6.1", "build": "25G76"},
		{"version": "26.6", "build": "25G72"},
	})
	stageVariantCache(t, workDir, "old", "25G72")
	stageVariantCache(t, workDir, "new", "25G76")

	// A DIFFERENT-versioned macOS sibling exists for the same CVE; it must not
	// hijack a row that already sits on the macOS release line.
	seedAppleCVERow(t, dir, variantPairRow("macOS", "26.6.2", "apple-cve-cve-2026-64715-macos-26-6-2-webkit"))
	row := variantPairRow("macOS", "26.6.1", "apple-cve-cve-2026-64715-macos-26-6-1-webkit")
	seedAppleCVERow(t, dir, row)

	item := yieldNextItemForAppleCVE(row, "variant-diff")
	intent := item.ExecutionIntent
	if intent == nil || intent.AppleCVEVariantDiff == nil {
		t.Fatalf("macOS row missing typed variant-diff intent: %+v", item)
	}
	diff := intent.AppleCVEVariantDiff
	if diff.OldVersion != "26.6" || diff.OldBuild != "25G72" || diff.NewVersion != "26.6.1" || diff.NewBuild != "25G76" {
		t.Fatalf("macOS row must keep its own version pair, got intent=%+v", diff)
	}
}

// MUST STILL FAIL: a non-macOS row with NO macOS sibling has no derivable
// carrier. It must fall through to the typed missing-pair blocker path rather
// than inventing a pair from a colliding version number.
func TestAppleCVEVariantDiffRefusesNonMacOSRowWithoutCarrierSibling(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	setYieldNextFixtureEnv(t, dir)
	workDir := filepath.Join(dir, "variant-diff")
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6.1", "build": "25G76"},
		{"version": "26.6", "build": "25G72"},
	})
	stageVariantCache(t, workDir, "old", "25G72")
	stageVariantCache(t, workDir, "new", "25G76")

	safari := variantPairRow("Safari", "26.6.1", "apple-cve-cve-2026-64715-safari-26-6-1-webkit")
	seedAppleCVERow(t, dir, safari) // no macOS sibling seeded

	if _, _, ok := appleCVEVariantDiffCommand(safari); ok {
		t.Fatal("a Safari row with no macOS sibling must not resolve a variant-diff pair")
	}
}

// RED before the fix: the predecessor was simply targets[i+1], i.e. ARRAY
// POSITION. The live manifest is appended to, not sorted, so 26.6.2 sat above
// the 27.0 betas and 26.1/26.2/26.3 were appended below 26.3.2. Position-based
// selection therefore returned a predecessor NEWER than the current build,
// diffing newer->older so an added guard reads as a removed one.
func TestAppleCVEMacOSVariantPairDerivesPredecessorByVersionNotPosition(t *testing.T) {
	dir := t.TempDir()
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6.2", "build": "25G83"},
		{"version": "27.0", "build": "26A5425a"},
		{"version": "27.0", "build": "26A5421a"},
		{"version": "26.6.1", "build": "25G76"},
		{"version": "26.1", "build": "25B78"},
		{"version": "26.2", "build": "25C56"},
	})
	for _, tc := range []struct {
		version   string
		wantPrior string
		why       string
	}{
		{"26.6.2", "25G76", "must skip the NEWER 27.0 betas listed above it"},
		{"26.2", "25B78", "must find the older 26.1 listed BELOW it in the array"},
	} {
		_, currentBuild, _, priorBuild := appleCVEMacOSVersionBuildPairForVersion(tc.version)
		if currentBuild == "" {
			t.Fatalf("version %s must resolve a current build", tc.version)
		}
		if priorBuild != tc.wantPrior {
			t.Fatalf("version %s prior=%q want %q: %s", tc.version, priorBuild, tc.wantPrior, tc.why)
		}
	}
	// The oldest version in the chain genuinely has no predecessor. Emitting a
	// NEWER one here is exactly the backwards-diff defect.
	if _, _, _, priorBuild := appleCVEMacOSVersionBuildPairForVersion("26.1"); priorBuild != "" {
		t.Fatalf("oldest chain version must have no predecessor, got %q", priorBuild)
	}
	// The same ordering must reach the adjacent-pair resolver, which shares the
	// defect and backs the no-same-line-predecessor park.
	oldBuild, newBuild, ok := appleCVEMacOSAdjacentVariantBuildPair("26.6.2")
	if !ok || oldBuild != "25G76" || newBuild != "25G83" {
		t.Fatalf("adjacent pair for 26.6.2 = %q->%q ok=%v, want 25G76->25G83", oldBuild, newBuild, ok)
	}
}

// OPPOSITE EDGE: a beta train lists several builds under ONE version. Those
// must keep their manifest-order adjacency (26A5425a's predecessor is the next
// 27.0 build, not the previous release line), or every beta diff turns into a
// whole-release diff.
func TestAppleCVEMacOSVariantPairKeepsSameVersionBetaTrainAdjacency(t *testing.T) {
	dir := t.TempDir()
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "26.6.2", "build": "25G83"},
		{"version": "27.0", "build": "26A5425a"},
		{"version": "27.0", "build": "26A5421a"},
		{"version": "27.0", "build": "26A5416b"},
		{"version": "26.6.1", "build": "25G76"},
	})
	currentVersion, currentBuild, priorVersion, priorBuild := appleCVEMacOSVersionBuildPairForVersion("27.0")
	if currentVersion != "27.0" || currentBuild != "26A5425a" {
		t.Fatalf("current=%s/%s, want 27.0/26A5425a", currentVersion, currentBuild)
	}
	if priorVersion != "27.0" || priorBuild != "26A5421a" {
		t.Fatalf("prior=%s/%s, want the adjacent 27.0 beta 26A5421a", priorVersion, priorBuild)
	}
}

// FAIL OPEN: an unparseable/unorderable version must not silently lose its
// predecessor. Chains whose versions cannot be compared keep manifest-order
// adjacency so an unobservable ordering never mass-parks the matrix.
func TestAppleCVEMacOSVariantPairFallsBackToManifestOrderForUnorderableVersions(t *testing.T) {
	dir := t.TempDir()
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "sequoia-b", "build": "24ZZZ2"},
		{"version": "sequoia-a", "build": "24ZZZ1"},
	})
	_, currentBuild, _, priorBuild := appleCVEMacOSVersionBuildPairForVersion("sequoia-b")
	if currentBuild != "24ZZZ2" || priorBuild != "24ZZZ1" {
		t.Fatalf("unorderable chain must keep manifest adjacency, got %q->%q", priorBuild, currentBuild)
	}
}

// A release build that shares its version with another release build must not
// pair with that sibling (fixed vs fixed). The same-version SEED stays a valid
// pre-release N-1; with no seed the pair falls to the strictly older version.
func TestAppleCVEMacOSVariantPairReleaseBuildSkipsSameVersionRelease(t *testing.T) {
	dir := t.TempDir()
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "27.2", "build": "26B123"},
		{"version": "27.2", "build": "26B118"},
		{"version": "27.2", "build": "26B5112a"},
		{"version": "27.0.1", "build": "26A434"},
	})
	oldBuild, newBuild, ok := appleCVEMacOSAdjacentVariantBuildPair("27.2")
	if !ok || oldBuild != "26B5112a" || newBuild != "26B123" {
		t.Fatalf("27.2 pair with seed = %q->%q ok=%v, want 26B5112a->26B123", oldBuild, newBuild, ok)
	}
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "27.2", "build": "26B123"},
		{"version": "27.2", "build": "26B118"},
		{"version": "27.0.1", "build": "26A434"},
	})
	oldBuild, newBuild, ok = appleCVEMacOSAdjacentVariantBuildPair("27.2")
	if !ok || oldBuild != "26A434" || newBuild != "26B123" {
		t.Fatalf("27.2 pair without seed = %q->%q ok=%v, want 26A434->26B123", oldBuild, newBuild, ok)
	}
}
