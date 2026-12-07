package variantdiff

import (
	"context"
	"os"
	"testing"
	"time"
)

// End-to-end proof on real shipping caches. Skipped unless both cache paths are given:
//
//	APPLEWORM_TEST_OLD_CACHE=.../25G76__MacOS/dyld_shared_cache_arm64e \
//	APPLEWORM_TEST_NEW_CACHE=/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e \
//	go test ./internal/variantdiff/ -run TestGuardStringChannelOnRealCaches -v
//
// The 25G76 cache is obtainable without downloading a full IPSW:
//
//	ipsw download ipsw --macos --build 25G76 --dyld --dyld-arch arm64e --confirm -o <dir>
func TestGuardStringChannelOnRealCaches(t *testing.T) {
	oldCache := os.Getenv("APPLEWORM_TEST_OLD_CACHE")
	newCache := os.Getenv("APPLEWORM_TEST_NEW_CACHE")
	if oldCache == "" || newCache == "" {
		t.Skip("set APPLEWORM_TEST_OLD_CACHE and APPLEWORM_TEST_NEW_CACHE to run the real-cache diff")
	}
	tool, err := lookPathIPSW(defaultIPSWToolPath)
	if err != nil {
		t.Skipf("ipsw unavailable: %v", err)
	}
	input := IPSWCrossVersionDiffInput{
		OldVersion:     "26.6.1/25G76",
		NewVersion:     "26.6.2/25G83",
		TargetImages:   []string{"/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO"},
		CommandTimeout: 10 * time.Minute,
	}
	leads, degenerate := collectGuardStringDiffLeads(context.Background(), tool, oldCache, newCache, input)
	if len(degenerate) != 0 {
		t.Fatalf("old-side baseline degenerate for %+v: the pair cannot support an absence claim", degenerate)
	}
	if len(leads) == 0 {
		t.Fatal("no guard-string leads from the real 25G76 -> 25G83 ImageIO pair")
	}
	const want = "*** ERROR: dstRowBytes overflow: dstWidth=%zu * (bpp/8)=%u\n"
	for i, lead := range leads {
		if lead.Metadata["guard_string"] != want {
			continue
		}
		// It has to be reachable, not buried: the whole point is that the function
		// channel's top leads on this pair are unrelated GIF churn.
		if i >= 10 {
			t.Errorf("CVE-2026-65346 guard found at rank position %d; too deep to act on", i)
		}
		t.Logf("CVE-2026-65346 guard surfaced at position %d/%d, rank %.2f, class %s",
			i, len(leads), lead.Rank, lead.Metadata["guard_string_class"])
		return
	}
	t.Fatalf("CVE-2026-65346 guard string absent from %d leads on the real pair", len(leads))
}
