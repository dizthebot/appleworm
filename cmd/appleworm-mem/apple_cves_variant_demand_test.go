package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func newVariantDemandStore(t *testing.T) *intelligence.AppleCVEStore {
	t.Helper()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// writeVariantDemandManifest pins the RESOLVER's target list and an EMPTY
// staging root. The two are deliberately separate inputs: a build in the
// manifest is one the resolver named, and only stageVariantDemandInput below
// makes it a real extracted input.
func writeVariantDemandManifest(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	manifest := filepath.Join(dir, "macos_variant_targets.json")
	writeTestFile(t, manifest, body)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	workDir := filepath.Join(dir, "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", workDir)
	return workDir
}

// stageVariantDemandInput materializes the ONLY thing that makes a build
// staged: an extracted dyld cache on disk under the variant work dir.
func stageVariantDemandInput(t *testing.T, workDir, side, build string) {
	t.Helper()
	writeTestFile(t, filepath.Join(workDir, side, build+"__MacOS", "dyld_shared_cache_arm64e"), "cache")
}

func stageVariantDemandKernelInput(t *testing.T, workDir, build string) {
	t.Helper()
	path := filepath.Join(filepath.Dir(workDir), "variant-kernel", build, "kernelcache.release.VirtualMac2,1")
	writeTestMachOARM64(t, path)
}

func stageVariantDemandComponentInput(t *testing.T, workDir, side, build, image string) {
	t.Helper()
	writeTestFile(t, filepath.Join(workDir, side, build+"__MacOS", "components", image), "component")
}

func TestAppleCVEVariantDemandStagesStandaloneComponentsByExactImage(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[{"version":"26.6.2","build":"25G83"},{"version":"26.6","build":"25G72"}]`)
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "apple-cve-cups", Product: "macOS", Version: "26.6.2", Priority: 120,
		TargetImages: []string{"/usr/sbin/cupsd"},
	}}
	demands := []intelligence.AppleCVEVariantDemand{{
		LeadKey: "apple-cve-cups", OldVersion: "26.6", OldBuild: "25G72", NewVersion: "26.6.2", NewBuild: "25G83",
	}}

	report := buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("standalone target falsely satisfied by dyld readiness: missing=%+v staged=%v", report.MissingBuilds, report.StagedBuilds)
	}
	for _, b := range report.MissingBuilds {
		if len(b.RequiredInputs) != 1 || b.RequiredInputs[0] != "components" {
			t.Fatalf("build %s required_inputs=%v, want components", b.Build, b.RequiredInputs)
		}
		if len(b.RequiredImages) != 1 || b.RequiredImages[0] != "/usr/sbin/cupsd" {
			t.Fatalf("build %s required_images=%v, want exact cupsd path", b.Build, b.RequiredImages)
		}
	}

	stageVariantDemandComponentInput(t, workDir, "old", "25G72", "usr/sbin/cupsd")
	stageVariantDemandComponentInput(t, workDir, "new", "25G83", "usr/sbin/cupsd")
	report = buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 0 || len(report.StagedBuilds) != 2 {
		t.Fatalf("exact component pair staged but demand remains: missing=%+v staged=%v", report.MissingBuilds, report.StagedBuilds)
	}
}

func TestAppleCVEVariantDemandPreservesMixedDyldAndComponentLanes(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[{"version":"26.6.2","build":"25G83"},{"version":"26.6","build":"25G72"}]`)
	stageVariantDemandComponentInput(t, workDir, "old", "25G72", "usr/sbin/cupsd")
	stageVariantDemandComponentInput(t, workDir, "new", "25G83", "usr/sbin/cupsd")
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "mixed", Product: "macOS", Version: "26.6.2", Priority: 120,
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit", "/usr/sbin/cupsd"},
	}}
	demands := []intelligence.AppleCVEVariantDemand{{
		LeadKey: "mixed", OldVersion: "26.6", OldBuild: "25G72", NewVersion: "26.6.2", NewBuild: "25G83",
	}}

	report := buildAppleCVEVariantDemandReportForRows(demands, rows)
	for _, b := range report.MissingBuilds {
		if len(b.RequiredInputs) != 2 || b.RequiredInputs[0] != "components" || b.RequiredInputs[1] != "dyld" {
			t.Fatalf("mixed row lost an input lane: build=%s inputs=%v", b.Build, b.RequiredInputs)
		}
	}
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("component-only staging falsely satisfied mixed row: missing=%+v staged=%v", report.MissingBuilds, report.StagedBuilds)
	}
}

func TestAppleCVEVariantDemandSynthesizesQueuedDiffRows(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[{"version":"26.6.2","build":"25G83"},{"version":"26.6","build":"25G72"}]`)
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "apple-cve-kernel", Product: "macOS", Version: "26.6.2",
		Status: "needs-diff", StatusSubstatus: "queued-diff", Priority: 110,
		TargetImages: []string{"com.apple.kernel"},
	}}

	report := buildAppleCVEVariantDemandReportForRows(nil, rows)

	if report.DemandRows != 1 {
		t.Fatalf("demand_rows=%d, want synthesized queued-diff row", report.DemandRows)
	}
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("missing=%+v, want both derived pair sides", report.MissingBuilds)
	}
	for _, b := range report.MissingBuilds {
		if len(b.RequiredInputs) != 1 || b.RequiredInputs[0] != "kernelcache" {
			t.Fatalf("build %s required_inputs=%v, want kernelcache", b.Build, b.RequiredInputs)
		}
	}
}

func TestAppleCVEVariantDemandSynthesizesMissingVersionCacheRows(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[{"version":"26.6.2","build":"25G83"},{"version":"26.6","build":"25G72"}]`)
	mk := func(sub string) []intelligence.AppleCVEMatrixRow {
		return []intelligence.AppleCVEMatrixRow{{
			LeadKey: "apple-cve-kernel", Product: "macOS", Version: "26.6.2",
			Status: "needs-diff", StatusSubstatus: sub, Priority: 110,
			TargetImages: []string{"com.apple.kernel"},
		}}
	}
	if r := buildAppleCVEVariantDemandReportForRows(nil, mk("missing-version-cache")); r.DemandRows != 1 || len(r.MissingBuilds) != 2 {
		t.Fatalf("missing-version-cache derived no demand: %+v", r)
	}
	if r := buildAppleCVEVariantDemandReportForRows(nil, mk("evidence-ref-missing")); r.DemandRows != 0 {
		t.Fatalf("non-staging needs-diff substatus must not derive demand: %+v", r)
	}
}

func TestAppleCVEVariantDemandBlockedStatedPair(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[{"version":"old","build":"TESTOLD"},{"version":"new","build":"TESTNEW"}]`)
	rows := []intelligence.AppleCVEMatrixRow{
		{LeadKey: "stated", Product: "macOS", Version: "test", Status: "deferred", StatusSubstatus: "blocked", DiffBlockerCode: intelligence.AppleCVEBlockerMissingPair, TargetImages: []string{"com.apple.kernel"}},
		{LeadKey: "unstated", Product: "macOS", Version: "test", Status: "deferred", StatusSubstatus: "blocked", DiffBlockerCode: intelligence.AppleCVEBlockerMissingPair, TargetImages: []string{"com.apple.kernel"}},
	}
	demands := []intelligence.AppleCVEVariantDemand{{LeadKey: "stated", OldVersion: "old", OldBuild: "TESTOLD", NewVersion: "new", NewBuild: "TESTNEW"}}
	report := buildAppleCVEVariantDemandReportForRows(demands, rows)
	if report.DemandRows != 1 || len(report.MissingBuilds) != 2 {
		t.Fatalf("blocked stated pair lost: demand_rows=%d missing=%+v", report.DemandRows, report.MissingBuilds)
	}
	for _, build := range report.MissingBuilds {
		if len(build.LeadKeys) != 1 || build.LeadKeys[0] != "stated" {
			t.Fatalf("unpaired blocked row admitted: %+v", build)
		}
	}
}

func TestAppleCVEVariantDemandReadmitsStaleNoSameLinePark(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[
		{"version":"27.0","build":"26A428"},
		{"version":"27.0","build":"26A5425a"}
	]`)
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "apple-cve-amfi", Product: "macOS", Version: "27",
		Status: "deferred", StatusSubstatus: appleCVESubstatusNoSameLinePredecessor, Priority: 125,
		TargetImages: []string{"com.apple.driver.AppleMobileFileIntegrity"},
	}}

	report := buildAppleCVEVariantDemandReportForRows(nil, rows)
	if len(report.DerivedPairs) == 0 {
		t.Fatal("stale no-same-line park hid all typed 27.0 pairs")
	}
	for _, pair := range report.DerivedPairs {
		if pair.LeadKey == rows[0].LeadKey && pair.OldBuild == "26A5425a" && pair.NewBuild == "26A428" {
			return
		}
	}
	t.Fatalf("derived pairs=%+v, want 26A5425a->26A428 for stale parked row", report.DerivedPairs)
}

func TestAppleCVEVariantDemandUsesStagedCrossTrainFallbackAndKeepsIdealMissing(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[
		{"version":"27.0","build":"26A5388g"},
		{"version":"26.6.2","build":"25G83"},
		{"version":"26.6.1","build":"25G76"},
		{"version":"26.6","build":"25G72"}
	]`)
	stageVariantDemandKernelInput(t, workDir, "25G76")
	stageVariantDemandKernelInput(t, workDir, "26A5388g")
	row := intelligence.AppleCVEMatrixRow{
		LeadKey: "apple-cve-kernel-first-of-train", Product: "macOS", Version: "27.0",
		Status: "needs-diff", StatusSubstatus: "queued-diff", Priority: 125,
		TargetImages: []string{"com.apple.kernel"},
	}

	report := buildAppleCVEVariantDemandReportForRows(nil, []intelligence.AppleCVEMatrixRow{row})
	var ideal, fallback bool
	for _, pair := range report.DerivedPairs {
		ideal = ideal || pair.OldBuild == "25G83"
		fallback = fallback || (pair.PairKind == appleCVEVariantPairKindShippingToNextTrainFirstBeta && pair.OldBuild == "25G76")
	}
	if !ideal || !fallback {
		t.Fatalf("derived boundary pairs ideal=%t fallback=%t: %+v", ideal, fallback, report.DerivedPairs)
	}
	missingIdeal := false
	for _, build := range report.MissingBuilds {
		missingIdeal = missingIdeal || build.Build == "25G83"
	}
	if !missingIdeal {
		t.Fatalf("ideal newest shipping build disappeared from missing demand: %+v", report.MissingBuilds)
	}
	staged := map[string]bool{}
	for _, build := range report.StagedBuilds {
		staged[build] = true
	}
	if !staged["25G76"] || !staged["26A5388g"] {
		t.Fatalf("usable fallback pair not credited as staged: %v", report.StagedBuilds)
	}
}

func TestAppleCVEVariantDemandRequiresEveryDemandedInputLane(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[{"version":"26.6.2","build":"25G83"},{"version":"26.6","build":"25G72"}]`)
	stageVariantDemandInput(t, workDir, "old", "25G72")
	stageVariantDemandInput(t, workDir, "new", "25G83")
	rows := []intelligence.AppleCVEMatrixRow{
		{LeadKey: "dyld", Product: "macOS", Version: "26.6.2", Priority: 100, TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}},
		{LeadKey: "kernel", Product: "macOS", Version: "26.6.2", Priority: 110, TargetImages: []string{"com.apple.kernel"}},
	}
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "dyld", OldVersion: "26.6", OldBuild: "25G72", NewVersion: "26.6.2", NewBuild: "25G83"},
		{LeadKey: "kernel", OldVersion: "26.6", OldBuild: "25G72", NewVersion: "26.6.2", NewBuild: "25G83"},
	}

	report := buildAppleCVEVariantDemandReportForRows(demands, rows)

	if len(report.MissingBuilds) != 2 {
		t.Fatalf("dyld-only staging falsely satisfied kernel demand: missing=%+v staged=%v", report.MissingBuilds, report.StagedBuilds)
	}
	for _, b := range report.MissingBuilds {
		if len(b.RequiredInputs) != 2 || b.RequiredInputs[0] != "dyld" || b.RequiredInputs[1] != "kernelcache" {
			t.Fatalf("build %s required_inputs=%v, want dyld+kernelcache", b.Build, b.RequiredInputs)
		}
	}

	stageVariantDemandKernelInput(t, workDir, "25G72")
	stageVariantDemandKernelInput(t, workDir, "25G83")
	report = buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 0 || len(report.StagedBuilds) != 2 {
		t.Fatalf("both input lanes staged but demand remains: missing=%+v staged=%v", report.MissingBuilds, report.StagedBuilds)
	}
}

// RED/GREEN: the exact failure this change repairs. Blocked rows used to carry
// their required pair only as status_reason prose, so no command could answer
// "which build does the loop most need staged". A build demanded by two rows
// must outrank a build demanded by one, deterministically.
func TestAppleCVEVariantDemandRanksUnstagedBuildsByRowCountThenPriority(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[{"version":"27.0","build":"26A5421a"},{"version":"26.6","build":"25G72"}]`)
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "lead-a", OldVersion: "15.6.1", OldBuild: "24G90", NewVersion: "15.7", NewBuild: "24G222"},
		{LeadKey: "lead-b", OldVersion: "15.6.1", OldBuild: "24G90", NewVersion: "15.7.1", NewBuild: "24G231"},
		{LeadKey: "lead-c", OldVersion: "14.8", OldBuild: "23J126", NewVersion: "14.8.1", NewBuild: "23J220"},
	}
	priorities := map[string]float64{"lead-a": 90, "lead-b": 120, "lead-c": 200}

	report := buildAppleCVEVariantDemandReport(demands, priorities)

	if !report.ManifestReadable || report.ManifestBuilds != 2 {
		t.Fatalf("manifest not read: readable=%t builds=%d", report.ManifestReadable, report.ManifestBuilds)
	}
	if report.DemandRows != 3 {
		t.Fatalf("demand_rows=%d, want 3", report.DemandRows)
	}
	if len(report.MissingBuilds) == 0 {
		t.Fatal("no missing builds reported; the demand ledger produced no stageable queue")
	}
	top := report.MissingBuilds[0]
	if top.Build != "24G90" || top.Rows != 2 {
		t.Fatalf("top demanded build=%+v, want 24G90 with rows=2", top)
	}
	if top.Version != "15.6.1" || len(top.Sides) != 1 || top.Sides[0] != "old" {
		t.Fatalf("top demanded build lost its typed identity: %+v", top)
	}
	if len(top.LeadKeys) != 2 || top.LeadKeys[0] != "lead-a" || top.LeadKeys[1] != "lead-b" {
		t.Fatalf("top demanded build lost row attribution: %+v", top)
	}
	// Among the single-row builds, the highest-priority row wins.
	var singles []string
	for _, b := range report.MissingBuilds[1:] {
		singles = append(singles, b.Build)
	}
	if len(singles) < 2 || singles[0] != "23J126" {
		t.Fatalf("single-row builds not ranked by row priority: %v", singles)
	}
}

// Opposite edge: neighboring valid behaviour must still work. A pair whose
// builds are actually EXTRACTED on this host is satisfied demand, not a staging
// request; reporting it would re-create the duplicate-request pile this report
// exists to remove.
func TestAppleCVEVariantDemandExcludesBuildsWithExtractedInputs(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[{"version":"26.6","build":"25G72"},{"version":"26.5.2","build":"25F84"}]`)
	stageVariantDemandInput(t, workDir, "old", "25F84")
	stageVariantDemandInput(t, workDir, "new", "25G72")
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "staged", OldVersion: "26.5.2", OldBuild: "25F84", NewVersion: "26.6", NewBuild: "25G72"},
		{LeadKey: "unstaged", OldVersion: "15.6.1", OldBuild: "24G90", NewVersion: "15.7", NewBuild: "24G222"},
	}

	report := buildAppleCVEVariantDemandReport(demands, map[string]float64{})

	for _, b := range report.MissingBuilds {
		if b.Build == "25F84" || b.Build == "25G72" {
			t.Fatalf("extracted build %q reported as missing demand: %+v", b.Build, report.MissingBuilds)
		}
	}
	if len(report.StagedBuilds) != 2 || report.StagedBuilds[0] != "25F84" || report.StagedBuilds[1] != "25G72" {
		t.Fatalf("staged_builds=%v, want both extracted builds credited as satisfied", report.StagedBuilds)
	}
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("genuinely unstaged demand was dropped: %+v", report.MissingBuilds)
	}
}

// RED/GREEN for the defect this change repairs: a build the RESOLVER has named
// in data/intel/macos_variant_targets.json but that nothing ever extracted is
// UNSTAGED demand. Crediting manifest membership as staged answered
// missing_builds=0 for 26.6.2/25G83 on 2026-09-04 while the pipeline snapshot
// simultaneously reported input_source=missing, so the staging queue stayed
// empty and the blocked rows never moved.
func TestAppleCVEVariantDemandCountsManifestBuildWithoutExtractedInputAsMissing(t *testing.T) {
	// Synthetic build IDs keep this staging-oracle test independent of the
	// machine running it. A real host build is legitimately ready via the live
	// dyld cache even when the test work directory is empty.
	workDir := writeVariantDemandManifest(t, `[{"version":"test-new","build":"TESTNEW"},{"version":"test-old","build":"TESTOLD"}]`)
	// Only the older side was ever extracted.
	stageVariantDemandInput(t, workDir, "old", "TESTOLD")
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "apple-cve-cve-2026-43794-macos-26-6-2-webkit", OldVersion: "test-old", OldBuild: "TESTOLD", NewVersion: "test-new", NewBuild: "TESTNEW"},
		{LeadKey: "apple-cve-cve-2026-43794-safari-26-6-1-webkit", OldVersion: "test-old", OldBuild: "TESTOLD", NewVersion: "test-new", NewBuild: "TESTNEW"},
	}

	report := buildAppleCVEVariantDemandReport(demands, map[string]float64{
		"apple-cve-cve-2026-43794-macos-26-6-2-webkit":  100,
		"apple-cve-cve-2026-43794-safari-26-6-1-webkit": 100,
	})

	if report.ManifestBuilds != 2 {
		t.Fatalf("manifest_builds=%d, want 2 resolver-named builds reported", report.ManifestBuilds)
	}
	if len(report.MissingBuilds) != 1 || report.MissingBuilds[0].Build != "TESTNEW" {
		t.Fatalf("manifest membership still credited as staged: missing=%+v staged=%v", report.MissingBuilds, report.StagedBuilds)
	}
	got := report.MissingBuilds[0]
	if got.Rows != 2 || got.MaxPriority != 100 || len(got.Sides) != 1 || got.Sides[0] != "new" {
		t.Fatalf("TESTNEW demand lost its typed identity: %+v", got)
	}
	if len(report.StagedBuilds) != 1 || report.StagedBuilds[0] != "TESTOLD" {
		t.Fatalf("staged_builds=%v, want only the extracted TESTOLD", report.StagedBuilds)
	}
}

// Must-still-fail: an INCOMPLETE extraction is not a staged input. A split cache
// missing its .01 subcache makes every diff against that build fail with "no
// such file or directory", so it has to stay on the staging queue.
func TestAppleCVEVariantDemandCarriesManifestSourceKind(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[{"version":"26.7","build":"25G229","source_type":"full-installer","installassistant_version":"26.7","ipsw_url":""}]`)
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "apple-cve-full-installer", OldVersion: "26.6", OldBuild: "25G72", NewVersion: "26.7", NewBuild: "25G229"},
	}
	report := buildAppleCVEVariantDemandReport(demands, map[string]float64{"apple-cve-full-installer": 140})
	var got *appleCVEVariantDemandBuild
	for i := range report.MissingBuilds {
		if report.MissingBuilds[i].Build == "25G229" {
			got = &report.MissingBuilds[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("full-installer build missing from demand report: %+v", report.MissingBuilds)
	}
	if got.SourceKind != "full-installer" {
		t.Fatalf("source_kind=%q, want full-installer: %+v", got.SourceKind, got)
	}
}

func TestAppleCVEVariantDemandCarriesProducerPlatform(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[]`)
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "apple-cve-ios-webkit", OldVersion: "26.5.2", OldBuild: "23F84", NewVersion: "26.6", NewBuild: "23G71"},
	}
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "apple-cve-ios-webkit", Product: "iOS", Version: "26.6", Priority: 120,
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
	}}

	report := buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("missing=%+v, want both iOS pair sides", report.MissingBuilds)
	}
	for _, build := range report.MissingBuilds {
		if build.Platform != "ios" {
			t.Fatalf("build %s platform=%q, want ios: %+v", build.Build, build.Platform, build)
		}
	}
}

func TestAppleCVEVariantDemandSkipsNegativeCachedIPadOSSource(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[]`)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(cwd) })
	observedAt := time.Now().UTC().Format(time.RFC3339)
	writeTestFile(t, filepath.Join("work", "variant-demand-stage-ipados-negative.json"), `{
		"records": {
			"ipados|18.7.9|22H355": {
				"platform": "ipados",
				"version": "18.7.9",
				"build": "22H355",
				"reason": "not-in-appledb",
				"rows": 1,
				"max_priority": 60,
				"observed_at": "`+observedAt+`",
				"appledb_images": 412
			}
		}
	}`)
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "apple-cve-ipados-zlib", OldVersion: "18.7.8", OldBuild: "22H352", NewVersion: "18.7.9", NewBuild: "22H355"},
	}
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey:                   "apple-cve-ipados-zlib",
		Product:                   "iOS",
		ReleaseName:               "iOS 18.7.9 and iPadOS 18.7.9",
		Version:                   "18.7.9",
		Status:                    "deferred",
		StatusSubstatus:           "blocked",
		DiffBlockerCode:           "catalog-miss",
		Priority:                  60,
		TargetImages:              []string{"/usr/lib/libz.1.dylib"},
		MissReviewStatus:          "complete",
		MissReviewRootCause:       "external-upstream",
		MissReviewAPPLEWORMChange: "no-change-justified",
	}}
	report := buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 1 || report.MissingBuilds[0].Build != "22H352" {
		t.Fatalf("old side should remain missing without its own negative cache: %+v", report.MissingBuilds)
	}
	writeTestFile(t, filepath.Join("work", "variant-demand-stage-ipados-negative.json"), `{
		"records": {
			"ipados|18.7.8|22H352": {
				"platform": "ipados",
				"version": "18.7.8",
				"build": "22H352",
				"reason": "not-in-appledb",
				"rows": 1,
				"max_priority": 60,
				"observed_at": "`+observedAt+`",
				"appledb_images": 412
			},
			"ipados|18.7.9|22H355": {
				"platform": "ipados",
				"version": "18.7.9",
				"build": "22H355",
				"reason": "not-in-appledb",
				"rows": 1,
				"max_priority": 60,
				"observed_at": "`+observedAt+`",
				"appledb_images": 412
			}
		}
	}`)
	report = buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 0 {
		t.Fatalf("negative cached iPadOS source still reported actionable missing builds: %+v", report.MissingBuilds)
	}
}

func TestAppleCVEVariantDemandPrefersBuildProducerOverProductLabel(t *testing.T) {
	_ = writeVariantDemandManifest(t, `[{"version":"26.6","build":"25G72"},{"version":"26.6.2","build":"25G83"}]`)
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "apple-cve-ios-labeled-macos-pair", OldVersion: "26.6", OldBuild: "25G72", NewVersion: "26.6.2", NewBuild: "25G83"},
	}
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "apple-cve-ios-labeled-macos-pair", Product: "iOS", Version: "26.6.2", Priority: 120,
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
	}}

	report := buildAppleCVEVariantDemandReportForRows(demands, rows)
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("missing=%+v, want both macOS pair sides", report.MissingBuilds)
	}
	for _, build := range report.MissingBuilds {
		if build.Platform != "macos" {
			t.Fatalf("build %s platform=%q, want macos from build producer: %+v", build.Build, build.Platform, build)
		}
	}
}

func TestAppleCVEVariantDemandTreatsIncompleteExtractionAsMissing(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[{"version":"test-new","build":"TESTNEW"}]`)
	writeTestFile(t, filepath.Join(workDir, "new", "TESTNEW__MacOS", "dyld_shared_cache_arm64e"), "header only")
	writeTestFile(t, filepath.Join(workDir, "new", "TESTNEW__MacOS", "dyld_shared_cache_arm64e.02"), "orphan subcache")
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "row", OldVersion: "test-old", OldBuild: "TESTOLD", NewVersion: "test-new", NewBuild: "TESTNEW"},
	}

	report := buildAppleCVEVariantDemandReport(demands, map[string]float64{})

	var builds []string
	for _, b := range report.MissingBuilds {
		builds = append(builds, b.Build)
	}
	if len(builds) != 2 || builds[0] != "TESTOLD" && builds[1] != "TESTOLD" {
		t.Fatalf("missing builds=%v, want both sides demanded", builds)
	}
	for _, b := range report.StagedBuilds {
		if b == "TESTNEW" {
			t.Fatalf("truncated extraction credited as staged: %v", report.StagedBuilds)
		}
	}
}

// Must-still-fail: an unreadable manifest is not evidence of "no demand". The
// report has to fail OPEN, or a host missing the file would silently report an
// empty staging queue while 1800 rows stay blocked.
func TestAppleCVEVariantDemandFailsOpenWhenManifestUnreadable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(dir, "absent.json"))
	t.Setenv("APPLEWORM_DIFF_WORKDIR", filepath.Join(dir, "variant-diff"))
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "lead-a", OldVersion: "15.6.1", OldBuild: "24G90", NewVersion: "15.7", NewBuild: "24G222"},
	}

	report := buildAppleCVEVariantDemandReport(demands, map[string]float64{})

	if report.ManifestReadable {
		t.Fatal("absent manifest reported as readable")
	}
	if len(report.MissingBuilds) != 2 {
		t.Fatalf("unreadable manifest suppressed demand instead of failing open: %+v", report.MissingBuilds)
	}
}

// Must-still-fail: malformed or half-stated demand must be rejected at the CLI
// and must never reach the ledger, or the stager would rank a build identity
// nothing can download.
func TestAppleCVERequiredPairFlagsRejectIncompleteOrMalformedPairs(t *testing.T) {
	cases := []struct {
		name             string
		lead, oldS, newS string
		blocker          string
		wantErr          bool
	}{
		{name: "both empty is opt-out", lead: "row", oldS: "", newS: "", wantErr: false},
		{name: "complete and well formed", lead: "row", oldS: "15.6.1/24G90", newS: "15.7/24G222", wantErr: false},
		{name: "half stated", lead: "row", oldS: "15.6.1/24G90", newS: "", wantErr: true},
		{name: "no lead selector", lead: "", oldS: "15.6.1/24G90", newS: "15.7/24G222", wantErr: true},
		{name: "malformed build token", lead: "row", oldS: "15.6.1/notabuild", newS: "15.7/24G222", wantErr: true},
		{name: "malformed version token", lead: "row", oldS: "fifteen/24G90", newS: "15.7/24G222", wantErr: true},
		{name: "missing separator", lead: "row", oldS: "24G90", newS: "15.7/24G222", wantErr: true},
		// The defect: a row may not park on the missing-pair blocker without
		// naming the pair, or `apple-cves variant-demand` stays empty while the
		// row is blocked and the ask rots as prose.
		{name: "missing-pair blocker without any pair", lead: "row", oldS: "", newS: "", blocker: intelligence.AppleCVEBlockerMissingPair, wantErr: true},
		{name: "missing-pair blocker half stated", lead: "row", oldS: "15.6.1/24G90", newS: "", blocker: intelligence.AppleCVEBlockerMissingPair, wantErr: true},
		{name: "missing-pair blocker without lead", lead: "", oldS: "", newS: "", blocker: intelligence.AppleCVEBlockerMissingPair, wantErr: true},
		{name: "missing-pair blocker with complete pair", lead: "row", oldS: "15.6.1/24G90", newS: "15.7/24G222", blocker: intelligence.AppleCVEBlockerMissingPair, wantErr: false},
		// Opposite edge: every other blocker code keeps the pair optional,
		// because no pair identity would make those rows stageable.
		{name: "missing-input blocker stays pair-optional", lead: "row", oldS: "", newS: "", blocker: intelligence.AppleCVEBlockerMissingInput, wantErr: false},
		{name: "extraction blocker stays pair-optional", lead: "row", oldS: "", newS: "", blocker: intelligence.AppleCVEBlockerExtraction, wantErr: false},
		{name: "cache-miss blocker stays pair-optional", lead: "row", oldS: "", newS: "", blocker: intelligence.AppleCVEBlockerCacheMiss, wantErr: false},
		{name: "none blocker stays pair-optional", lead: "row", oldS: "", newS: "", blocker: intelligence.AppleCVEBlockerNone, wantErr: false},
		{name: "unstated blocker stays pair-optional", lead: "row", oldS: "", newS: "", blocker: "", wantErr: false},
		// A malformed pair is still rejected under the missing-pair blocker.
		{name: "missing-pair blocker with malformed build", lead: "row", oldS: "15.6.1/nope", newS: "15.7/24G222", blocker: intelligence.AppleCVEBlockerMissingPair, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAppleCVERequiredPairFlags(tc.lead, tc.oldS, tc.newS, tc.blocker)
			if tc.wantErr && err == nil {
				t.Fatalf("validateAppleCVERequiredPairFlags(%q,%q,%q,%q) accepted an unusable pair", tc.lead, tc.oldS, tc.newS, tc.blocker)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validateAppleCVERequiredPairFlags(%q,%q,%q,%q) rejected a valid pair: %v", tc.lead, tc.oldS, tc.newS, tc.blocker, err)
			}
		})
	}
}

// The ledger itself must reject what the CLI validator rejects, so a
// programmatic caller cannot bypass the gate, and a re-mark must CORRECT a row's
// demand rather than duplicate it.
func TestAppleCVEVariantDemandLedgerRejectsBadPairsAndDedupesByLead(t *testing.T) {
	store := newVariantDemandStore(t)
	ctx := context.Background()

	if _, err := store.RecordAppleCVEVariantDemand(ctx, "", "15.6.1/24G90", "15.7/24G222"); err == nil {
		t.Fatal("ledger accepted demand with no lead key")
	}
	if _, err := store.RecordAppleCVEVariantDemand(ctx, "row", "15.6.1/24G90", "15.7/24G90"); err == nil {
		t.Fatal("ledger accepted a pair whose two sides are the same build")
	}
	if _, err := store.RecordAppleCVEVariantDemand(ctx, "row", "15.6.1/24G90", "15.7/bogus"); err == nil {
		t.Fatal("ledger accepted a malformed build token")
	}
	if got, err := store.AppleCVEVariantDemands(ctx); err != nil || len(got) != 0 {
		t.Fatalf("rejected demand leaked into the ledger: rows=%+v err=%v", got, err)
	}

	if _, err := store.RecordAppleCVEVariantDemand(ctx, "row", "15.6.1/24G90", "15.7/24G222"); err != nil {
		t.Fatalf("valid demand rejected: %v", err)
	}
	if _, err := store.RecordAppleCVEVariantDemand(ctx, "row", "14.8/23J126", "14.8.1/23J220"); err != nil {
		t.Fatalf("corrected demand rejected: %v", err)
	}
	got, err := store.AppleCVEVariantDemands(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("re-mark duplicated demand instead of correcting it: %+v", got)
	}
	if got[0].OldBuild != "23J126" || got[0].NewBuild != "23J220" {
		t.Fatalf("re-mark did not correct the stored pair: %+v", got[0])
	}
}

// TestAppleCVEVariantDemandEmitsSiblingTrainSameDayFixPairs pins root cause 3 of
// work/overseer-source-requests/2026-09-18-appledb-rc3-is-not-producer-absent-and-sibling-train-fix-pairs.md:
// a CVE Apple backported into more than one shipping line of the same product on
// the same day must derive each OTHER line's own same-line (previous-shipping ->
// fix) pair, tagged sibling-train-same-day-fix. Before the fix the row could only
// ever derive its own line's noisy beta->GM pool, so the clean localization
// window was structurally invisible and the row rotted at needs-diff.
func TestAppleCVEVariantDemandEmitsSiblingTrainSameDayFixPairs(t *testing.T) {
	writeVariantDemandManifest(t, `[
		{"version":"27.0.1","build":"26A434"},
		{"version":"27.0","build":"26A428"},
		{"version":"26.7","build":"25G229"},
		{"version":"26.6.2","build":"25G83"},
		{"version":"15.8","build":"24H23"},
		{"version":"15.7.9","build":"24G830"}
	]`)
	// Depth-3 macOS CVE: the same fix shipped in 27.0.1, 26.7, and 15.8. Only the
	// 27.0.1 row is actionable/queued; the sibling rows populate the depth map.
	rows := []intelligence.AppleCVEMatrixRow{
		{
			LeadKey: "apple-cve-cve-2026-28968-macos-27-kernel", CVEID: "CVE-2026-28968",
			Product: "macOS", Version: "27.0.1", Priority: 150,
			Status: "needs-diff", StatusSubstatus: "queued-diff",
			TargetImages: []string{"com.apple.kernel"},
		},
		{LeadKey: "sib-26-7", CVEID: "CVE-2026-28968", Product: "macOS", Version: "26.7", Status: "covered"},
		{LeadKey: "sib-15-8", CVEID: "CVE-2026-28968", Product: "macOS", Version: "15.8", Status: "covered"},
		// Depth-1 control: a different CVE on only one line must emit NO sibling pair.
		{
			LeadKey: "apple-cve-solo-macos-27-kernel", CVEID: "CVE-2026-99999",
			Product: "macOS", Version: "27.0.1", Priority: 90,
			Status: "needs-diff", StatusSubstatus: "queued-diff",
			TargetImages: []string{"com.apple.kernel"},
		},
	}

	report := buildAppleCVEVariantDemandReportForRows(nil, rows)

	kindsByLead := map[string]map[string]string{}
	for _, p := range report.DerivedPairs {
		if kindsByLead[p.LeadKey] == nil {
			kindsByLead[p.LeadKey] = map[string]string{}
		}
		kindsByLead[p.LeadKey][p.OldBuild+"->"+p.NewBuild] = p.PairKind
	}

	deep := kindsByLead["apple-cve-cve-2026-28968-macos-27-kernel"]
	// Must-still-work: the row's own same-line pair is still emitted.
	if deep["26A428->26A434"] != appleCVEVariantPairKindSameLine {
		t.Fatalf("own same-line pair missing or wrong kind: %+v", deep)
	}
	// Root-cause-3 behavior: each OTHER line's same-line pair is emitted, tagged sibling.
	if deep["25G83->25G229"] != appleCVEVariantPairKindSiblingTrainSameDayFix {
		t.Fatalf("26.7 sibling-train pair (25G83->25G229) missing or wrong kind: %+v", deep)
	}
	if deep["24G830->24H23"] != appleCVEVariantPairKindSiblingTrainSameDayFix {
		t.Fatalf("15.8 sibling-train pair (24G830->24H23) missing or wrong kind: %+v", deep)
	}

	// Adversarial opposite edge: the depth-1 CVE must NOT gain a sibling pair, and
	// must keep its own same-line pair intact.
	solo := kindsByLead["apple-cve-solo-macos-27-kernel"]
	if solo["26A428->26A434"] != appleCVEVariantPairKindSameLine {
		t.Fatalf("depth-1 row lost its same-line pair: %+v", solo)
	}
	for pair, kind := range solo {
		if kind == appleCVEVariantPairKindSiblingTrainSameDayFix {
			t.Fatalf("depth-1 row falsely emitted sibling-train pair %s: %+v", pair, solo)
		}
	}
}

// RED/GREEN for 2026-10-15: iOS/iPadOS demand whose device dyld caches were
// staged under work/variant-diff-ios / -ipados was reported missing because the
// readiness predicate only looked at the macOS work dir, so the autostage
// actuator relaunched for 58h with no demand progress.
func TestAppleCVEVariantDemandCreditsStagedMobileDyldCaches(t *testing.T) {
	workDir := writeVariantDemandManifest(t, `[]`)
	parent := filepath.Dir(workDir)
	t.Setenv("APPLEWORM_IOS_DIFF_WORKDIR", filepath.Join(parent, "variant-diff-ios"))
	t.Setenv("APPLEWORM_IPADOS_DIFF_WORKDIR", filepath.Join(parent, "variant-diff-ipados"))
	// iOS lane holds the new build; iPadOS lane holds the old one.
	writeTestFile(t, filepath.Join(parent, "variant-diff-ios", "new", "TMNEW__iPhone17,1", "dyld_shared_cache_arm64e"), "cache")
	writeTestFile(t, filepath.Join(parent, "variant-diff-ipados", "old", "TMOLD__iPad16,3_4_5_6", "dyld_shared_cache_arm64e"), "cache")
	// Must-still-fail neighbours: a mobile build present only as a macOS-dir
	// cache, or only as a __MacOS root inside a mobile dir, is NOT staged.
	stageVariantDemandInput(t, workDir, "new", "TMMACONLY")
	writeTestFile(t, filepath.Join(parent, "variant-diff-ipados", "new", "TMMACROOT__MacOS", "dyld_shared_cache_arm64e"), "cache")
	rows := []intelligence.AppleCVEMatrixRow{
		{LeadKey: "ios-ready", Product: "iOS 26.6 and iPadOS 26.6", Status: "needs-diff", StatusSubstatus: "queued-diff"},
		{LeadKey: "ios-unready", Product: "iOS 26.6.1 and iPadOS 26.6.1", Status: "needs-diff", StatusSubstatus: "queued-diff"},
		{LeadKey: "mac-ready", Product: "macOS Tahoe 26.6", Status: "needs-diff", StatusSubstatus: "queued-diff"},
	}
	demands := []intelligence.AppleCVEVariantDemand{
		{LeadKey: "ios-ready", OldVersion: "o", OldBuild: "TMOLD", NewVersion: "n", NewBuild: "TMNEW"},
		{LeadKey: "ios-unready", OldVersion: "o2", OldBuild: "TMMACROOT", NewVersion: "n2", NewBuild: "TMMACONLY"},
		{LeadKey: "mac-ready", OldVersion: "o3", OldBuild: "TMMACONLY", NewVersion: "n3", NewBuild: "TMMACONLY2"},
	}
	stageVariantDemandInput(t, workDir, "new", "TMMACONLY2")

	report := buildAppleCVEVariantDemandReportForRows(demands, rows)

	missing := map[string]appleCVEVariantDemandBuild{}
	for _, b := range report.MissingBuilds {
		missing[b.Build] = b
	}
	for _, b := range []string{"TMOLD", "TMNEW", "TMMACONLY2"} {
		if _, ok := missing[b]; ok {
			t.Fatalf("staged build %s still reported missing: %+v", b, report.MissingBuilds)
		}
	}
	if b, ok := missing["TMMACROOT"]; !ok || b.Platform != "ipados" {
		t.Fatalf("mobile build backed only by a __MacOS root must stay missing: %+v", report.MissingBuilds)
	}
	// TMMACONLY is demanded by both an iPadOS row and a macOS row (mixed); the
	// macOS cache satisfies the conservative mixed check.
	if _, ok := missing["TMMACONLY"]; ok {
		t.Fatalf("mixed-platform build with a staged macOS cache reported missing: %+v", report.MissingBuilds)
	}
	if appleCVEVariantDemandDyldInputReady("TMMACONLY", "ios") {
		t.Fatalf("macOS-dir-only cache must not satisfy iOS demand")
	}
}
