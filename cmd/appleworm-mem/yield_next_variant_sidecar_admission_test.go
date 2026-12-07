package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const liveHostDyldCache = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"

// writeVariantLeadPair stages one work/variant-diff/leads artifact plus its
// adjacent sidecar and the coverage marker the refresh run would have written.
func writeVariantLeadPair(t *testing.T, name string, sidecar map[string]any, marker map[string]any) string {
	t.Helper()
	leadsDir := filepath.Join("work", "variant-diff", "leads")
	if err := os.MkdirAll(leadsDir, 0o755); err != nil {
		t.Fatalf("mkdir leads: %v", err)
	}
	leads := []map[string]any{{
		"id": "ipswxd-sidecar-probe", "source": "ipsw-cross-version-diff", "lead_type": "patched_function",
		"target_binary": "/System/Library/Frameworks/ImageIO.framework/ImageIO", "target_function": "BCReadPlugin::decode",
		"old_version": "27.0", "new_version": "27.0", "confidence": 0.9, "rank": 0.9,
		"hypothesis": "dest buffer size overflow guard added", "evidence": "...",
		"tags": []string{"ipsw", "cross-version", "image"},
	}}
	body, err := json.Marshal(leads)
	if err != nil {
		t.Fatalf("marshal leads: %v", err)
	}
	leadPath := filepath.Join(leadsDir, name)
	if err := os.WriteFile(leadPath, body, 0o644); err != nil {
		t.Fatalf("write leads: %v", err)
	}
	if sidecar != nil {
		raw, err := json.Marshal(sidecar)
		if err != nil {
			t.Fatalf("marshal sidecar: %v", err)
		}
		if err := os.WriteFile(leadPath+".sidecar", raw, 0o644); err != nil {
			t.Fatalf("write sidecar: %v", err)
		}
	}
	if marker != nil {
		coverageDir := filepath.Join("work", "variant-diff", "coverage")
		if err := os.MkdirAll(coverageDir, 0o755); err != nil {
			t.Fatalf("mkdir coverage: %v", err)
		}
		raw, err := json.Marshal(marker)
		if err != nil {
			t.Fatalf("marshal marker: %v", err)
		}
		markerName := name[:len("26A5421a__26A5425a")] + ".json"
		if err := os.WriteFile(filepath.Join(coverageDir, markerName), raw, 0o644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
	}
	return leadPath
}

// RED: the exact shipped defect. Filename claims 26A5421a->26A5425a and the
// coverage marker agrees, but the sidecar names the 25D2140 staged cache on the
// old side. yield-next must emit nothing for that artifact.
func TestYieldNextRejectsVariantLeadWhoseSidecarNamesADifferentOldCache(t *testing.T) {
	t.Chdir(t.TempDir())
	stubHostOSForYieldNext(t, "27.0", "26A5425a")

	leadPath := writeVariantLeadPair(t, "26A5421a__26A5425a__arm64e__0abae7bb.json",
		map[string]any{
			"completion_status":         "complete",
			"cache_provenance_complete": true,
			"old_cache":                 "/Users/example/appleworm/work/variant-diff/old/25D2140__MacOS/dyld_shared_cache_arm64e",
			"new_cache":                 liveHostDyldCache,
			"lead_count":                25,
		},
		map[string]any{
			"platform": "macos", "old_build": "26A5421a", "new_build": "26A5425a",
			"old_input": "/Users/example/ipsw-macos/27.0/UniversalMac_27.0_26A5421a_Restore.ipsw",
			"new_input": liveHostDyldCache,
		})

	if mismatch := variantDiffLeadSidecarBuildMismatch(leadPath); mismatch == "" {
		t.Fatal("sidecar naming a 25D2140 old cache under a 26A5421a filename must report a build mismatch")
	}
	if !variantDiffLeadFileHasInvalidCachePair(leadPath) {
		t.Fatal("coverage marker agreeing with the filename must not admit a lead file whose sidecar names a different cache")
	}
	if items := yieldNextFromVariantDiffLeads(yieldNextOptions{MinReward: 0, ledgersLoaded: true}); len(items) != 0 {
		t.Fatalf("yield-next served %d row(s) from a build-mismatched variant-diff artifact: %+v", len(items), items)
	}
}

// RED (second shipped shape): the filename's NEW build is not the host build,
// yet the sidecar says the diff read the LIVE host cache on that side.
func TestYieldNextRejectsVariantLeadWhoseSidecarNamesTheLiveCacheForANonHostBuild(t *testing.T) {
	t.Chdir(t.TempDir())
	stubHostOSForYieldNext(t, "27.0", "26A5425a")

	leadPath := writeVariantLeadPair(t, "26A5416b__26A5421a__arm64e__515b8905.json",
		map[string]any{
			"completion_status":         "complete",
			"cache_provenance_complete": true,
			"old_cache":                 "/Users/example/appleworm/work/variant-diff/old/26A5416b__MacOS/dyld_shared_cache_arm64e",
			"new_cache":                 liveHostDyldCache,
			"lead_count":                6,
		}, nil)

	if !variantDiffLeadFileHasInvalidCachePair(leadPath) {
		t.Fatal("a lead labelled ->26A5421a whose sidecar read the live 26A5425a cache must be rejected")
	}
	if items := yieldNextFromVariantDiffLeads(yieldNextOptions{MinReward: 0, ledgersLoaded: true}); len(items) != 0 {
		t.Fatalf("yield-next served %d row(s) from a live-cache/label mismatch: %+v", len(items), items)
	}
}

// GREEN opposite edge #1: a live-cache NEW side that genuinely IS the host build
// must stay admissible. This is the normal host-side pairing and the check must
// not turn every live-cache diff into a rejection.
func TestYieldNextAdmitsVariantLeadWhoseLiveCacheSideMatchesTheHostBuild(t *testing.T) {
	t.Chdir(t.TempDir())
	stubHostOSForYieldNext(t, "27.0", "26A5425a")

	leadPath := writeVariantLeadPair(t, "26A5421a__26A5425a__arm64e__14fb4018.json",
		map[string]any{
			"completion_status":         "complete",
			"cache_provenance_complete": true,
			"old_cache":                 "/Users/example/appleworm/work/variant-diff/old/26A5421a__MacOS/dyld_shared_cache_arm64e",
			"new_cache":                 liveHostDyldCache,
			"lead_count":                12,
		},
		map[string]any{
			"platform": "macos", "old_build": "26A5421a", "new_build": "26A5425a",
			"old_input": "/Users/example/ipsw-macos/27.0/UniversalMac_27.0_26A5421a_Restore.ipsw",
			"new_input": liveHostDyldCache,
		})

	if mismatch := variantDiffLeadSidecarBuildMismatch(leadPath); mismatch != "" {
		t.Fatalf("matching host-build live-cache pairing must not be reported as a mismatch: %s", mismatch)
	}
	if variantDiffLeadFileHasInvalidCachePair(leadPath) {
		t.Fatal("a correctly-provenanced 26A5421a->host-build lead must remain admissible")
	}
	if items := yieldNextFromVariantDiffLeads(yieldNextOptions{MinReward: 0, ledgersLoaded: true}); len(items) != 1 {
		t.Fatalf("want 1 admitted variant-diff row, got %d: %+v", len(items), items)
	}
}

// GREEN opposite edge #2: an artifact with NO sidecar, and one whose sidecar
// carries no cache fields, must still be served. The predicate may only reject
// on observed disagreement, never on absent provenance, or it would retroactively
// blank every pre-provenance lead batch.
func TestYieldNextAdmitsVariantLeadWithAbsentOrSilentSidecar(t *testing.T) {
	t.Chdir(t.TempDir())
	stubHostOSForYieldNext(t, "27.0", "26A5425a")

	noSidecar := writeVariantLeadPair(t, "25F84__25G72__arm64e__aaaaaaaa.json", nil, nil)
	if variantDiffLeadFileHasInvalidCachePair(noSidecar) {
		t.Fatal("a lead artifact with no sidecar must not be rejected")
	}

	silent := writeVariantLeadPair(t, "25F84__25G72__arm64e__bbbbbbbb.json",
		map[string]any{"completion_status": "complete", "lead_count": 3}, nil)
	if mismatch := variantDiffLeadSidecarBuildMismatch(silent); mismatch != "" {
		t.Fatalf("a sidecar with unobservable cache identity must stay admissible: %s", mismatch)
	}
	if variantDiffLeadFileHasInvalidCachePair(silent) {
		t.Fatal("a legacy sidecar without cache fields must not be rejected")
	}
	if items := yieldNextFromVariantDiffLeads(yieldNextOptions{MinReward: 0, ledgersLoaded: true}); len(items) == 0 {
		t.Fatal("legacy variant-diff artifacts must still be served")
	}
}

func TestYieldNextSkipsCachedNoChangedFunctionLead(t *testing.T) {
	t.Chdir(t.TempDir())
	path := writeVariantLeadPair(t, "25F84__25G72__arm64e__aaaaaaaa.json", nil, nil)
	noCodeDelta := []map[string]any{{
		"id": "ipswxd-no-code-delta", "source": "ipsw-cross-version-diff", "lead_type": "modified_surface_binary",
		"target_binary": "/usr/libexec/fixture", "target_function": "_sampleSymbol",
		"old_version": "26.5.2", "new_version": "26.6", "confidence": 0.9, "rank": 0.9,
		"metadata": map[string]string{"function_starts_status": "no-changed-function", "changed_function_count": "0"},
	}}
	raw, err := json.Marshal(noCodeDelta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if items := yieldNextFromVariantDiffLeads(yieldNextOptions{ledgersLoaded: true}); len(items) != 0 {
		t.Fatalf("cached non-code delta was leased: %+v", items)
	}
}

// Producer-side guard: `appleworm-mem diff` calls the same predicate before writing a
// cache, so a single resolvable disagreeing side must fail closed there too.
func TestDiffCacheBuildIdentityMismatchFailsClosedOnOneResolvableSide(t *testing.T) {
	stubHostOSForYieldNext(t, "27.0", "26A5425a")

	wrongOld := diffCacheSidecar{
		OldCache: "/root/work/variant-diff/old/25D2140__MacOS/dyld_shared_cache_arm64e",
		NewCache: liveHostDyldCache,
	}
	if got := diffCacheBuildIdentityMismatch("26A5421a__26A5425a__arm64e__0abae7bb.json", wrongOld); got == "" {
		t.Fatal("a resolvable OLD side disagreeing with the filename must fail closed even when the other side is a live cache")
	}

	rightOld := diffCacheSidecar{
		OldCache: "/root/work/variant-diff/old/26A5421a__MacOS/dyld_shared_cache_arm64e",
		NewCache: liveHostDyldCache,
	}
	if got := diffCacheBuildIdentityMismatch("26A5421a__26A5425a__arm64e__0abae7bb.json", rightOld); got != "" {
		t.Fatalf("an agreeing pair must stay admissible, got %q", got)
	}

	onlyOldObservable := diffCacheSidecar{
		OldCache: "/root/work/variant-diff/old/26A5421a__MacOS/dyld_shared_cache_arm64e",
	}
	if got := diffCacheBuildIdentityMismatch("26A5421a__26A5425a__arm64e__0abae7bb.json", onlyOldObservable); got != "" {
		t.Fatalf("an agreeing observable side plus an absent side must stay admissible, got %q", got)
	}

	neitherObservable := diffCacheSidecar{}
	if got := diffCacheBuildIdentityMismatch("26A5416b__26A5421a__arm64e__legacy.json", neitherObservable); got != "" {
		t.Fatalf("a fully unobservable sidecar must stay admissible, got %q", got)
	}
}

// Real-tree certification, derived (no filename is hardcoded): every variant-diff
// leads artifact this repo would actually SERVE must agree with the caches its
// own sidecar says produced it. Artifacts that disagree are expected to exist —
// they are the ones this guard exists to hold back — so the assertion is on the
// admitted set, not on the tree.
func TestRepoVariantDiffLeadArtifactsServedHaveConsistentCacheProvenance(t *testing.T) {
	t.Chdir("../..")
	paths, err := filepath.Glob(filepath.Join("work", "variant-diff*", "leads", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Skip("no staged variant-diff lead artifacts in this tree")
	}
	admitted, rejected := 0, 0
	for _, path := range paths {
		if variantDiffLeadFileHasInvalidCachePair(path) {
			rejected++
			continue
		}
		admitted++
		if mismatch := variantDiffLeadSidecarBuildMismatch(path); mismatch != "" {
			t.Fatalf("yield-next would serve an artifact whose sidecar disagrees with its filename: %s", mismatch)
		}
	}
	t.Logf("variant-diff lead artifacts: admitted=%d rejected=%d total=%d", admitted, rejected, len(paths))
}
