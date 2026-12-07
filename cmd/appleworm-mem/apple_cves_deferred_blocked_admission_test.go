package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// The input/cache park must be recognised by its STRUCTURED (status, substatus) pair, not by
// prose in status_reason/diff_evidence.
//
// RED before the fix: appleCVEDeferredMissingCacheBlocker additionally required one of two
// legacy phrases ("blocker=missing input/cache", "auto-deferred by apple-cves audit:
// blocked-needs-diff" + "input/cache blocker"). Any producer that worded its own blocker parked
// the row at deferred/blocked with, e.g., "producer-absent: exact Sonoma 14.8.7/14.8.8 arm64e
// kernelcache pair not staged" -- and repairAllAppleCVENeedsDiffCaches never scanned it again,
// so the row could not return even after its inputs were staged.
//
// Measured on the live 3539-row matrix when the fix landed: 2182 rows at deferred/blocked, 1649
// re-admitted by the prose gate, 533 stranded permanently, 465 of those still carrying a
// concrete mapped target -- including priority-145 / CVSS-9.8 Kernel and IOKit rows. 64 unfixed
// hunter source requests under work/overseer-source-requests/ describe instances of this class.

// deferredBlockedStore stages one deferred/blocked row. staged=false omits the dyld caches, so
// the row is admitted by the sweep but is NOT cache-ready -- the branch where the mapping
// artifact has to survive.
func deferredBlockedStore(t *testing.T, staged bool, reason, diffEvidence string, images []string) (*intelligence.AppleCVEStore, intelligence.AppleCVEMatrixRow) {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.4","build":"25E246"},
		{"version":"26.3.2","build":"25D2140"}
	]`)
	if staged {
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25D2140__MacOS", "dyld_shared_cache_arm64e"), "old cache")
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25E246__MacOS", "dyld_shared_cache_arm64e"), "new cache")
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-43805",
		AdvisoryURL:     "https://support.apple.com/en-us/126794",
		ReleaseName:     "macOS Tahoe 26.4",
		Product:         "macOS",
		Version:         "26.4",
		Component:       "IOKit",
		Impact:          "An app may be able to execute arbitrary code with kernel privileges",
		Category:        "memory_corruption",
		VulnClass:       "out-of-bounds write",
		Status:          "deferred",
		StatusSubstatus: "blocked",
		StatusReason:    reason,
		Priority:        145,
		CVSSScore:       9.8,
		DiffEvidence:    diffEvidence,
		TargetImages:    images,
		LeadKey:         "apple-cve-cve-2026-43805-macos-26-4-iokit",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store, row
}

const deferredBlockedDSCTarget = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices"

// A producer-worded park whose inputs ARE staged must be re-admitted and queued for diff.
// This is the payoff case: the row was never wrong, only invisible.
func TestAppleCVERepairCacheAdmitsProducerWordedDeferredBlockedPark(t *testing.T) {
	store, row := deferredBlockedStore(t, true,
		"producer-absent: exact Sonoma 14.8.7/14.8.8 arm64e kernelcache pair not staged",
		"producer-absent: exact Sonoma 14.8.7/14.8.8 arm64e kernelcache pair not staged",
		[]string{deferredBlockedDSCTarget})
	if !appleCVEDeferredMissingCacheBlocker(row) {
		t.Fatal("deferred/blocked park not recognised by its structured (status, substatus) pair")
	}
	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 || result.CacheReady != 1 {
		t.Fatalf("result=%+v, want the producer-worded park scanned and requeued cache-ready, not invisible to the sweep", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "queued-diff" {
		t.Fatalf("stored row=%+v, want needs-diff/queued-diff after requeue", got)
	}
}

// Admitted but NOT cache-ready, with diff_evidence already pointing at the mapping artifact (no
// prior_evidence= tail to unwrap): the row must land under needs-diff/missing-version-cache with
// its mapping and targets intact, where the needs-diff timeout enforcer can still see it.
// Without the already-in-place branch this resolves to "nothing recoverable" and noop-status,
// i.e. the structured re-admission would be a no-op for exactly the mapped rows it exists for.
func TestAppleCVERepairCachePreservesInPlaceMappingOnUnstagedDeferredBlockedPark(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "CVE-2026-43805_IOKIT_TARGET_MAP.md")
	writeTestFile(t, artifact, "# concrete Apple-signed carrier map with sha256")
	store, row := deferredBlockedStore(t, false,
		"requeued by miss-review: prior 'covered' was a ref-repair audit placeholder",
		artifact, []string{deferredBlockedDSCTarget})

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 {
		t.Fatalf("result=%+v, want the unstaged producer-worded park scanned", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "missing-version-cache" {
		t.Fatalf("stored row=%+v, want needs-diff/missing-version-cache so the row stays visible to the diff queue", got)
	}
	if got.DiffEvidence != artifact {
		t.Fatalf("diff_evidence=%q, want the mapping artifact %q preserved verbatim", got.DiffEvidence, artifact)
	}
	if len(got.TargetImages) != 1 || got.TargetImages[0] != deferredBlockedDSCTarget {
		t.Fatalf("target_images=%v, want the concrete mapped target preserved", got.TargetImages)
	}
}

// MUST-STILL-FAIL: nothing recoverable means keep the row as it is. A park whose evidence is
// prose with a dangling prior_evidence= pointer and no readable artifact must NOT be promoted
// out of deferred on the strength of a path that does not resolve -- that would trade a rotted
// verdict for a lying one.
func TestAppleCVERepairCacheKeepsDeferredBlockedParkWithNoRecoverableEvidence(t *testing.T) {
	store, row := deferredBlockedStore(t, false,
		"blocker=missing input/cache: prior_evidence=none",
		"blocker=missing input/cache: prior_evidence=/nonexistent/never/written.md",
		[]string{deferredBlockedDSCTarget})

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 {
		t.Fatalf("result=%+v, want the park scanned", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "deferred" || got.StatusSubstatus != "blocked" {
		t.Fatalf("stored row=%+v, want the park kept when no readable mapping artifact exists", got)
	}
	if appleCVERestoredMappingEvidence(row) != "" {
		t.Fatal("a dangling prior_evidence= pointer and unreadable diff_evidence must yield no restorable artifact")
	}
}

// OPPOSITE EDGE: the neighbouring deferred substatuses must keep their own semantics. Widening
// admission to the (deferred, blocked) pair must not swallow the typed parks or the non-Apple
// and historical-victim states, each of which has a different unlock condition.
func TestAppleCVEDeferredBlockedPredicateDoesNotClaimNeighbouringParks(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    string
		substatus string
	}{
		{"no-same-line-predecessor", "deferred", appleCVESubstatusNoSameLinePredecessor},
		{"evidence-ref-missing", "deferred", appleCVESubstatusEvidenceRefMissing},
		{"historical-victim-required", "deferred", "historical-victim-required"},
		{"third-party-upstream", "deferred", "third-party-upstream"},
		{"needs-diff-missing-version-cache", "needs-diff", "missing-version-cache"},
		{"covered-closed", "covered", "closed"},
		{"dead-closed", "dead", "closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := intelligence.AppleCVEMatrixRow{
				Status:          tc.status,
				StatusSubstatus: tc.substatus,
				StatusReason:    "blocker=missing input/cache: legacy phrase must not override the structured pair",
				DiffEvidence:    "blocker=missing input/cache: legacy phrase must not override the structured pair",
			}
			if appleCVEDeferredMissingCacheBlocker(row) {
				t.Fatalf("%s/%s must not be classified as the input/cache park", tc.status, tc.substatus)
			}
		})
	}
}

// A legacy deferred row stamped third-party-upstream (the retired Apple-authored-only scope park)
// has no missing-cache blocker, so the cache-repair sweep must leave it entirely alone.
func TestAppleCVERepairCacheLeavesThirdPartyUpstreamParkAlone(t *testing.T) {
	store, row := deferredBlockedStore(t, true, "deferred: CVE assigned by third party", "upstream", []string{deferredBlockedDSCTarget})
	if err := store.MarkLeadTargetsWithContext(context.Background(), row.LeadKey, "deferred", "third-party-upstream",
		"deferred: CVE assigned by third party or open source upstream, not Apple-authored bounty work", "upstream", row.TargetImages); err != nil {
		t.Fatal(err)
	}
	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 0 {
		t.Fatalf("result=%+v, want the third-party-upstream park excluded from the sweep", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "deferred" || got.StatusSubstatus != "third-party-upstream" {
		t.Fatalf("stored row=%+v, want the legacy park untouched", got)
	}
}
