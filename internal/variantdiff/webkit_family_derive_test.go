package variantdiff

import (
	"strings"
	"testing"
)

// Verbatim rows from the real oracle, kept as the fixture so the parser is
// tested against ipsw's actual column layout and not a prettified guess:
//
//	ipsw dyld info --dylibs work/variant-diff/old/25F84__MacOS/dyld_shared_cache_arm64e
const dyldDylibTableFixture25F84 = `
 101: (624.2.5.11.8)       /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib
 232: (8.1.12.0.0)         /System/Library/PrivateFrameworks/GPUWrangler.framework/Versions/A/GPUWrangler
 447: (624.2.5.11.8)       /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebKitLegacy.framework/Versions/A/WebKitLegacy
 484: (624.2.5.11.8)       /System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore
 538: (624.2.5.11.8)       /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore
 554: (624.2.5.11.8)       /System/Library/Frameworks/WebKit.framework/Versions/A/WebKit
 970: (7624.2.5.11.8)      /System/Library/PrivateFrameworks/WebInspector.framework/Versions/A/WebInspector
 977: (624.2.5.11.8)       /System/iOSSupport/System/Library/PrivateFrameworks/WebCore.framework/Versions/A/WebCore
1426: (624.2.5.11.8)       /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libANGLE-shared.dylib
1461: (624.2.5.11.8)       /System/Library/PrivateFrameworks/SafariShared.framework/Versions/A/SafariShared
1600: (624.2.5.11.8)       /System/Library/Frameworks/SafariServices.framework/Versions/A/SafariServices
1700: (624.2.5.11.8)       /System/Library/Frameworks/AuthenticationServices.framework/Versions/A/AuthenticationServices
2923: (624.2.5.11.8)       /System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU
3341: (3005.28.0.0.0)      /System/iOSSupport/System/Library/AccessibilityBundles/WebKit.axbundle/Versions/A/WebKit
`

// loads(image) fixture, verbatim shape of `ipsw dyld macho <cache> <image> --loads`.
// Dependency direction is what separates the engine from its clients: WebCore
// pulls ANGLE/WebGPU/libwebrtc/JSC, WebKit re-exports WebKitLegacy, and Safari
// depends on WebKit rather than the reverse.
func fixtureLoads25F84(image string) []string {
	switch {
	case strings.HasSuffix(image, "/WebCore.framework/Versions/A/WebCore"):
		return parseMachoLoadDylibs(`
029: LC_LOAD_WEAK_DYLIB          /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libANGLE-shared.dylib (624.2.5)
030: LC_LOAD_WEAK_DYLIB          /System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU (624.2.5)
036: LC_LOAD_WEAK_DYLIB          /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib (624.2.5)
047: LC_LOAD_DYLIB               /System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore (624.2.5)
048: LC_LOAD_DYLIB               /usr/lib/libobjc.A.dylib (228.0.0)
`)
	case strings.HasSuffix(image, "/WebKit.framework/Versions/A/WebKit"):
		return parseMachoLoadDylibs(`
015: LC_REEXPORT_DYLIB           /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebKitLegacy.framework/Versions/A/WebKitLegacy (624.2.5)
052: LC_LOAD_DYLIB               /System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore (624.2.5)
056: LC_LOAD_DYLIB               /System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore (624.2.5)
`)
	}
	return nil
}

// The failure this fixes: the ANGLE image must be derived from the cache table
// even though no literal list names it.
func TestDeriveWebKitFamilyPicksUpANGLE(t *testing.T) {
	derived := deriveWebKitFamily(parseDyldDylibTable(dyldDylibTableFixture25F84), fixtureLoads25F84)
	const angle = "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libANGLE-shared.dylib"
	if !containsString(derived, angle) {
		t.Fatalf("derivation must return the WebKit-versioned ANGLE image; got %#v", derived)
	}
	for _, want := range []string{
		"/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore",
		"/System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU",
	} {
		if !containsString(derived, want) {
			t.Fatalf("derivation dropped WebKit-versioned image %q; got %#v", want, derived)
		}
	}
}

// Opposite edge: version equality must not drag in unrelated or duplicated
// images. WebInspector is a different lineage (7624.x), GPUWrangler is unrelated,
// and the Catalyst mirror plus the axbundles only double diff cost.
func TestDeriveWebKitFamilyRejectsForeignAndMirroredImages(t *testing.T) {
	derived := deriveWebKitFamily(parseDyldDylibTable(dyldDylibTableFixture25F84), fixtureLoads25F84)
	// Measured on the real 25F84 arm64e cache: version equality ALONE matches 23
	// images because Safari's own frameworks ship on the WebKit version train.
	// Admitting them would triple the per-row diff cost and starve the per-image
	// lead budget for the engine images that actually carry WebKit CVEs.
	for _, reject := range []string{
		"/System/Library/PrivateFrameworks/SafariShared.framework/Versions/A/SafariShared",
		"/System/Library/Frameworks/SafariServices.framework/Versions/A/SafariServices",
		"/System/Library/Frameworks/AuthenticationServices.framework/Versions/A/AuthenticationServices",
		"/System/Library/PrivateFrameworks/WebInspector.framework/Versions/A/WebInspector",
		"/System/Library/PrivateFrameworks/GPUWrangler.framework/Versions/A/GPUWrangler",
		"/System/iOSSupport/System/Library/PrivateFrameworks/WebCore.framework/Versions/A/WebCore",
		"/System/iOSSupport/System/Library/AccessibilityBundles/WebKit.axbundle/Versions/A/WebKit",
	} {
		if containsString(derived, reject) {
			t.Fatalf("derivation must not admit %q; got %#v", reject, derived)
		}
	}
}

// Must-still-fail: no anchor in the table means the oracle did not answer, so
// the caller keeps its fallback set instead of being silently emptied.
func TestDeriveWebKitFamilyWithoutAnchorReturnsNothing(t *testing.T) {
	const noWebKit = " 232: (8.1.12.0.0)  /System/Library/PrivateFrameworks/GPUWrangler.framework/Versions/A/GPUWrangler\n"
	if derived := deriveWebKitFamily(parseDyldDylibTable(noWebKit), fixtureLoads25F84); len(derived) != 0 {
		t.Fatalf("no WebKit anchor must derive nothing, not a guess; got %#v", derived)
	}
	if derived := deriveWebKitFamily(parseDyldDylibTable("garbage\nnot a table\n"), fixtureLoads25F84); len(derived) != 0 {
		t.Fatalf("unparsable table must derive nothing; got %#v", derived)
	}
}

// Widening is scoped: a non-WebKit row must never be expanded, otherwise every
// operator-scoped diff silently grows into a WebKit run.
func TestWebKitFamilyRequestedIsScoped(t *testing.T) {
	if webKitFamilyRequested([]string{"/System/Library/Frameworks/ImageIO.framework/ImageIO"}) {
		t.Fatal("an ImageIO-scoped diff must not be treated as a WebKit-family request")
	}
	if !webKitFamilyRequested([]string{"/System/Library/Frameworks/WebKit.framework/WebKit"}) {
		t.Fatal("the short WebKit spelling must count as a WebKit-family request")
	}
	if !webKitFamilyRequested([]string{"/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore"}) {
		t.Fatal("the Versions/A JavaScriptCore spelling must count as a WebKit-family request")
	}
}

// expandWebKitFamilyTargets must be a no-op when the cache cannot be read (empty
// path): a failed oracle may not shrink or replace the caller's scope.
func TestExpandWebKitFamilyTargetsKeepsScopeWhenCacheUnreadable(t *testing.T) {
	in := []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}
	got := expandWebKitFamilyTargets(t.Context(), "ipsw", "", in)
	if len(got) != len(in) || got[0] != in[0] {
		t.Fatalf("unreadable cache must leave the requested scope untouched; got %#v", got)
	}
	other := []string{"/System/Library/Frameworks/ImageIO.framework/ImageIO"}
	if got := expandWebKitFamilyTargets(t.Context(), "ipsw", "", other); len(got) != 1 || got[0] != other[0] {
		t.Fatalf("non-WebKit scope must be untouched; got %#v", got)
	}
}
