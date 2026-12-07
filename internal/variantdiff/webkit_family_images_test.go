package variantdiff

import "testing"

// TestWebKitFamilyImagesIncludeWebCore pins the CVE-2026-64728 miss: WebKit's
// DOM/security-policy code (WebCore::SecurityContext::enforceSandboxFlags) lives
// in a THIRD dylib that the WebKit-family target map omitted, so every
// iframe/origin-policy CVE was scoped to images structurally incapable of
// containing the fix and returned lead_count=0 as "clean".
//
// Ground truth (deterministic oracle, not prose):
//
//	ipsw dyld info --dylibs work/variant-diff/old/25G72__MacOS/dyld_shared_cache_arm64e
//	538: (624.4.5.11.5) /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore
func TestWebKitFamilyImagesIncludeWebCore(t *testing.T) {
	const webCore = "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore"
	if !containsString(WebKitFamilyImages(), webCore) {
		t.Fatalf("WebKit-family image set must carry the WebCore install name proven present in the cache dylib table; got %#v", WebKitFamilyImages())
	}
}

// Opposite edge: widening the family must not drop the two images that already
// worked, and the default coverage watchlist must inherit the whole family.
func TestWebKitFamilyImagesKeepJSCAndWebKitAndFeedDefaultWatchlist(t *testing.T) {
	for _, want := range []string{
		"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
		"/System/Library/Frameworks/WebKit.framework/WebKit",
	} {
		if !containsString(WebKitFamilyImages(), want) {
			t.Fatalf("WebKit-family image set dropped %q; got %#v", want, WebKitFamilyImages())
		}
	}
	for _, want := range WebKitFamilyImages() {
		if !containsString(defaultIPSWTargetImages, want) {
			t.Fatalf("default coverage watchlist must inherit WebKit-family image %q; got %#v", want, defaultIPSWTargetImages)
		}
	}
}

// Adversarial: the accessor must hand out a copy. A caller that appends to or
// mutates the returned slice must not be able to corrupt the canonical set for
// every other consumer -- that is exactly how a shared target map silently drifts.
func TestWebKitFamilyImagesAccessorIsNotAliased(t *testing.T) {
	first := WebKitFamilyImages()
	if len(first) == 0 {
		t.Fatal("WebKitFamilyImages must not be empty")
	}
	first[0] = "/tmp/attacker-controlled"
	second := WebKitFamilyImages()
	if second[0] == "/tmp/attacker-controlled" {
		t.Fatalf("WebKitFamilyImages returned an aliased slice; mutation leaked into the canonical set: %#v", second)
	}
}

// TestWebKitFamilyImagesIncludeANGLEAndSiblingCodeImages pins the CVE-2026-43709
// miss: the ANGLE Metal backend UAF (rx::ContextMtl::onOcclusionQueryBegin,
// bugzilla 314398) is fixed ENTIRELY inside libANGLE-shared.dylib, a separate
// WebKit-versioned cache image the family set omitted. Every queued diff for
// that row therefore ran over three images that structurally cannot contain the
// fix, emitted 57 unrelated leads, and left the row rotting in needs-diff.
//
// Ground truth is the cache's own dylib table, NOT the prose in the source
// request (whose WebGPU and libwebrtc paths were both wrong):
//
//	ipsw dyld info --dylibs work/variant-diff/old/25F84__MacOS/dyld_shared_cache_arm64e
//	 101: (624.2.5.11.8) .../WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib
//	 447: (624.2.5.11.8) .../WebKitLegacy.framework/Versions/A/WebKitLegacy
//	1426: (624.2.5.11.8) .../WebCore.framework/Versions/A/Frameworks/libANGLE-shared.dylib
//	2923: (624.2.5.11.8) /System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU
func TestWebKitFamilyImagesIncludeANGLEAndSiblingCodeImages(t *testing.T) {
	for _, want := range []string{
		"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libANGLE-shared.dylib",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebKitLegacy.framework/Versions/A/WebKitLegacy",
		"/System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib",
	} {
		if !containsString(WebKitFamilyImages(), want) {
			t.Fatalf("WebKit-family image set must carry %q (proven present in the 25F84 cache dylib table at WebKit's own LC_ID version); got %#v", want, WebKitFamilyImages())
		}
	}
}
