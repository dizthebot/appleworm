package main

import "testing"

// RED before fix: a row whose version names only the TRAIN ("macOS Golden Gate
// 27", shape appleCVEVariantFirstOfTrainVersion already recognises) shares no
// exact normalized version with any chain entry, and AppleOSVersionSameLine
// ("27.2","27") is false, so appleCVEVariantReleaseLineIndexes returned an
// empty line, the pairs producer emitted ZERO pairs, and
// appleCVEMacOSAdjacentDyldPairReady could never be satisfied. Every macOS 27
// Heimdal/GSS row was therefore permanently un-ready on the dyld lane while the
// bytes were already staged. The doc on appleCVEVariantReleaseLineIndexes
// already promises this train fallback; the implementation did not deliver it.
func TestVariantPairsResolveTrainOnlyVersion(t *testing.T) {
	dir := t.TempDir()
	writeVariantChainFixture(t, dir, []map[string]string{
		{"version": "27.2", "build": "26B118"},
		{"version": "27.2", "build": "26B5112a"},
		{"version": "26.7.2", "build": "25G332"},
	})

	if got := appleCVEMacOSVariantPairsForVersion("27"); len(got) == 0 {
		t.Fatalf("train-only version 27 derived 0 pairs; want a non-empty train-boundary/beta pair")
	}
	if _, _, ok := appleCVEMacOSAdjacentVariantBuildPair("27"); ok {
		return
	}
	for _, pair := range appleCVEMacOSVariantPairsForVersion("27") {
		if pair.OldBuild == "" || pair.NewBuild == "" || pair.OldBuild == pair.NewBuild {
			t.Fatalf("degenerate pair %+v", pair)
		}
	}
}
