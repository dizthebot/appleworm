package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

// TestComponentImageMapWebKitFamilyMatchesCanonicalSet pins the CVE-2026-64728
// miss at the third consumer: the component->images map answered the component
// literally named "webcore" with a list that did not contain WebCore.
func TestComponentImageMapWebKitFamilyMatchesCanonicalSet(t *testing.T) {
	want := variantdiff.WebKitFamilyImages()
	for _, component := range []string{"webkit", "webcore", "javascriptcore"} {
		got := appleCVEComponentMacOSImages(component)
		joined := strings.Join(got, "\n")
		for _, image := range want {
			if !strings.Contains(joined, image) {
				t.Fatalf("component %q image map missing canonical WebKit-family image %q: %#v", component, image, got)
			}
		}
	}
}

// Structural drift guard across ALL THREE consumers. This is the test that makes
// the whole class impossible: the target map existed as three independent copies
// and every one of them omitted WebCore. If a future edit widens one consumer
// without the others, this fails.
func TestWebKitFamilyTargetMapHasNoDriftAcrossConsumers(t *testing.T) {
	canonical := variantdiff.WebKitFamilyImages()

	// The variantdiff default coverage watchlist is asserted against the same
	// canonical set inside its own package
	// (TestWebKitFamilyImagesKeepJSCAndWebKitAndFeedDefaultWatchlist); this guard
	// covers the two consumers visible from cmd.
	consumers := map[string][]string{
		"intelligence.TargetImagesForAppleComponent(WebKit)": intelligence.TargetImagesForAppleComponent(
			"WebKit", "Processing maliciously crafted web content may lead to an unexpected Safari crash."),
		"cmd.appleCVEComponentMacOSImages(webkit)": appleCVEComponentMacOSImages("webkit"),
	}

	for name, images := range consumers {
		joined := strings.Join(images, "\n")
		for _, image := range canonical {
			if !strings.Contains(joined, image) {
				t.Fatalf("consumer %s drifted from the canonical WebKit family: missing %q", name, image)
			}
		}
	}
}

// Opposite edge: the drift guard must not turn every component into a WebKit
// target. An unrelated component's map must stay free of the family.
func TestNonWebKitComponentImageMapExcludesWebKitFamily(t *testing.T) {
	got := appleCVEComponentMacOSImages("cups")
	joined := strings.Join(got, "\n")
	for _, image := range variantdiff.WebKitFamilyImages() {
		if strings.Contains(joined, image) {
			t.Fatalf("component cups must not carry WebKit-family image %q: %#v", image, got)
		}
	}
}
