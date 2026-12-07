package intelligence

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

// TestWebKitComponentTargetsCarryWholeCanonicalFamily pins the CVE-2026-64728
// miss. The WebKit component target map returned only JavaScriptCore + WebKit,
// so an advisory whose fix lives in WebCore (iframe sandbox policy:
// WebCore::SecurityContext::enforceSandboxFlags, 25F84 0x1a863052c -> 25G72
// 0x1a8b486ec) was scoped to images that structurally cannot contain it and the
// row sat at changed-leaf-required for multiple cycles.
func TestWebKitComponentTargetsCarryWholeCanonicalFamily(t *testing.T) {
	targets := TargetImagesForAppleComponent("WebKit", "Processing maliciously crafted web content may lead to an unexpected Safari crash.")
	joined := strings.Join(targets, "\n")
	for _, want := range variantdiff.WebKitFamilyImages() {
		if !strings.Contains(joined, want) {
			t.Fatalf("WebKit component targets missing canonical family image %q: %+v", want, targets)
		}
	}
}

// Structural drift guard: the intelligence target map must not carry its own
// private copy of the family. If a future edit adds an image to one consumer
// only, this fails.
func TestWebKitTargetsAreTheCanonicalFamilySetNotAPrivateCopy(t *testing.T) {
	got := appleCVEWebKitTargets()
	want := variantdiff.WebKitFamilyImages()
	if len(got) != len(want) {
		t.Fatalf("appleCVEWebKitTargets drifted from the canonical WebKit family: got %#v want %#v", got, want)
	}
	for _, image := range want {
		if !strings.Contains(strings.Join(got, "\n"), image) {
			t.Fatalf("appleCVEWebKitTargets missing canonical image %q: %#v", image, got)
		}
	}
}

// Opposite edge: widening the WebKit family must not leak WebCore into an
// unrelated component's target map.
func TestNonWebKitComponentDoesNotInheritWebCore(t *testing.T) {
	const webCore = "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore"
	for _, component := range []string{"CoreText", "ImageIO", "Kernel"} {
		targets := TargetImagesForAppleComponent(component, "A memory corruption issue was addressed with improved bounds checking.")
		if strings.Contains(strings.Join(targets, "\n"), webCore) {
			t.Fatalf("component %s must not inherit the WebCore image: %+v", component, targets)
		}
	}
}
