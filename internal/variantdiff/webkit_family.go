package variantdiff

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The WebKit family is the second target-map gap of the same class in this
// package: the literal set first omitted WebCore (CVE-2026-64728 reported
// lead_count=0 as "clean"), then omitted libANGLE-shared.dylib, which is where
// CVE-2026-43709 (rx::ContextMtl::onOcclusionQueryBegin, bugzilla 314398) was
// fixed in full -- so every queued diff for that row ran over images that
// structurally cannot contain the fix and the row rotted in needs-diff.
//
// A literal slice that has to be amended each time Apple adds a WebKit-versioned
// dylib will keep failing this way. The durable fix is to DERIVE the family from
// the cache itself at diff time, using two structured facts the cache already
// carries:
//
//  1. LC_ID_DYLIB current-version equality with WebCore. WebKit stamps every
//     image it ships with one shared version, so this is an exact membership
//     test with no maintenance:
//
//     ipsw dyld info --dylibs <cache>
//     538: (624.2.5.11.8) .../WebCore.framework/Versions/A/WebCore   <- anchor
//     1426: (624.2.5.11.8) .../WebCore.framework/.../libANGLE-shared.dylib
//     2923: (624.2.5.11.8) /System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU
//
//  2. Load-command dependency direction from the anchors. Version equality ALONE
//     is too wide: on 25F84 it matches 23 images, because Safari, SafariShared,
//     AuthenticationServices and friends ship on the same version train. Those
//     depend on WebKit, not the reverse, so walking LC_LOAD_DYLIB /
//     LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB outward from WebKit and WebCore
//     keeps the engine images and drops the clients:
//
//     ipsw dyld macho <cache> .../WebCore --loads
//     029: LC_LOAD_WEAK_DYLIB  .../libANGLE-shared.dylib (624.2.5)
//     030: LC_LOAD_WEAK_DYLIB  /System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU
//
// webKitFamilyImages stays as the offline fallback for consumers that scope a
// CVE row before any cache is resolved.

// dyldDylibTableLineRE parses one row of `ipsw dyld info --dylibs <cache>`:
// an index, the LC_ID_DYLIB current-version in parentheses, then the install name.
var dyldDylibTableLineRE = regexp.MustCompile(`^\s*\d+:\s*\(([^)]*)\)\s+(/\S.*?)\s*$`)

type dyldDylibEntry struct {
	Version     string
	InstallName string
}

func parseDyldDylibTable(text string) []dyldDylibEntry {
	var out []dyldDylibEntry
	for _, line := range strings.Split(stripANSI(text), "\n") {
		m := dyldDylibTableLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		version := strings.TrimSpace(m[1])
		install := strings.TrimSpace(m[2])
		if version == "" || install == "" {
			continue
		}
		out = append(out, dyldDylibEntry{Version: version, InstallName: install})
	}
	return out
}

// webKitFamilyAnchorSuffixes are the install-name tails whose LC_ID version
// DEFINES the family for a given cache. They are derived from the canonical
// fallback set, not invented here: WebCore first, WebKit second.
func webKitFamilyAnchorSuffixes() []string {
	return []string{
		"/WebCore.framework/Versions/A/WebCore",
		"/WebKit.framework/Versions/A/WebKit",
	}
}

// isMacOSNativeCacheImage rejects the Catalyst mirror and the accessibility
// bundles. /System/iOSSupport/** duplicates the same source into separate images
// that double diff cost without adding a macOS-reachable leaf, and *.axbundle
// carries an unrelated version lineage.
func isMacOSNativeCacheImage(installName string) bool {
	if strings.HasPrefix(installName, "/System/iOSSupport/") {
		return false
	}
	return !strings.Contains(installName, ".axbundle/")
}

// webKitFamilyVersion returns the LC_ID current-version that defines the family
// for this cache, or "" when no anchor is present (wrong cache, unparsable
// output) -- in which case the caller must keep its fallback set.
func webKitFamilyVersion(entries []dyldDylibEntry) string {
	for _, suffix := range webKitFamilyAnchorSuffixes() {
		for _, entry := range entries {
			if !isMacOSNativeCacheImage(entry.InstallName) {
				continue
			}
			if strings.HasSuffix(entry.InstallName, suffix) {
				return entry.Version
			}
		}
	}
	return ""
}

// webKitFamilyAnchorImages returns the install names in this cache that seed the
// dependency walk: the versioned WebCore and WebKit images themselves.
func webKitFamilyAnchorImages(entries []dyldDylibEntry, version string) []string {
	var out []string
	for _, suffix := range webKitFamilyAnchorSuffixes() {
		for _, entry := range entries {
			if entry.Version != version || !isMacOSNativeCacheImage(entry.InstallName) {
				continue
			}
			if strings.HasSuffix(entry.InstallName, suffix) {
				out = append(out, entry.InstallName)
			}
		}
	}
	return dedupeStrings(out)
}

// machoLoadDylibRE parses a dependency row of `ipsw dyld macho <cache> <image> --loads`:
//
//	029: LC_LOAD_WEAK_DYLIB          /System/Library/.../libANGLE-shared.dylib (624.2.5)
var machoLoadDylibRE = regexp.MustCompile(`LC_(?:LOAD_DYLIB|LOAD_WEAK_DYLIB|REEXPORT_DYLIB)\s+(/\S+)`)

func parseMachoLoadDylibs(text string) []string {
	var out []string
	for _, m := range machoLoadDylibRE.FindAllStringSubmatch(stripANSI(text), -1) {
		if name := strings.TrimSpace(m[1]); name != "" {
			out = append(out, name)
		}
	}
	return dedupeStrings(out)
}

// webKitFamilyDependencyWalkDepth bounds the outward walk. Depth 2 reaches every
// engine image shipped today (WebKit -> WebCore -> ANGLE/WebGPU/libwebrtc) with
// one hop of headroom for an image Apple adds behind an existing one.
const webKitFamilyDependencyWalkDepth = 2

// deriveWebKitFamily walks outward from the cache's WebKit/WebCore anchors and
// keeps every dependency stamped at the family version. loads(image) must return
// that image's LC_LOAD_* install names.
func deriveWebKitFamily(entries []dyldDylibEntry, loads func(image string) []string) []string {
	version := webKitFamilyVersion(entries)
	if version == "" {
		return nil
	}
	inFamily := make(map[string]bool)
	for _, entry := range entries {
		if entry.Version == version && isMacOSNativeCacheImage(entry.InstallName) {
			inFamily[entry.InstallName] = true
		}
	}
	frontier := webKitFamilyAnchorImages(entries, version)
	if len(frontier) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, image := range frontier {
		seen[image] = true
		out = append(out, image)
	}
	for depth := 0; depth < webKitFamilyDependencyWalkDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, image := range frontier {
			for _, dep := range loads(image) {
				if seen[dep] || !inFamily[dep] {
					continue
				}
				seen[dep] = true
				out = append(out, dep)
				next = append(next, dep)
			}
		}
		frontier = next
	}
	return dedupeStrings(out)
}

// webKitFamilyRequested reports whether the caller's image list already scopes
// any member of the canonical WebKit family. Membership is decided on the
// expanded install-name candidate sets, so the short and Versions/A spellings of
// the same image both count.
func webKitFamilyRequested(images []string) bool {
	family := make(map[string]bool)
	for _, image := range expandDyldImageList(webKitFamilyImages) {
		family[image] = true
	}
	for _, image := range expandDyldImageList(images) {
		if family[image] {
			return true
		}
	}
	return false
}

var (
	dyldDylibTableMu    sync.Mutex
	dyldDylibTableCache = map[string][]dyldDylibEntry{}
)

func cachedDyldDylibTable(ctx context.Context, toolPath, cachePath string) []dyldDylibEntry {
	if strings.TrimSpace(cachePath) == "" {
		return nil
	}
	dyldDylibTableMu.Lock()
	entries, ok := dyldDylibTableCache[cachePath]
	dyldDylibTableMu.Unlock()
	if ok {
		return entries
	}
	text, err := runIPSWCommand(ctx, 10*time.Minute, toolPath, "dyld", "info", "--dylibs", cachePath)
	if err != nil {
		// A failed listing must never shrink or invalidate the fallback set; it
		// only means this run cannot widen it. Do not memoize a failure.
		return nil
	}
	entries = parseDyldDylibTable(text)
	dyldDylibTableMu.Lock()
	dyldDylibTableCache[cachePath] = entries
	dyldDylibTableMu.Unlock()
	return entries
}

// expandWebKitFamilyTargets widens a WebKit-scoped diff to every WebKit-versioned
// engine image the cache actually ships. It is a no-op for a request that does
// not name a WebKit-family image, and a no-op when the cache cannot be read.
func expandWebKitFamilyTargets(ctx context.Context, toolPath, cachePath string, images []string) []string {
	if len(images) == 0 || !webKitFamilyRequested(images) {
		return images
	}
	entries := cachedDyldDylibTable(ctx, toolPath, cachePath)
	if len(entries) == 0 {
		return images
	}
	derived := deriveWebKitFamily(entries, func(image string) []string {
		text, err := runIPSWCommand(ctx, 10*time.Minute, toolPath, "dyld", "macho", cachePath, image, "--loads")
		if err != nil {
			return nil
		}
		return parseMachoLoadDylibs(text)
	})
	if len(derived) == 0 {
		return images
	}
	return dedupeStrings(append(append([]string(nil), images...), derived...))
}
