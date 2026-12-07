package main

import (
	"strings"
	"testing"
)

// The 26.4 CUPS row persisted this exact paragraph as a SECOND target image
// because admission only checked the "/usr/" prefix. It holds commas, so the
// comma-joined -images transport re-split it into four entries on the far side
// and the queue's predicted artifact filename was never written.
// Source: ./bin/appleworm-mem apple-cves leads -lead apple-cve-cve-2026-28893-macos-26-4-cups
const cupsProseTargetImageScrape = "/usr/sbin/cupsd is present on both sides but its standalone Mach-O bytes changed between macOS 26.3.2 (25D2140) and 26.4 (25E246). LC_FUNCTION_STARTS body-hash comparison shows 275 of 390 functions changed (ratio 0.7051) after masking PC-relative immediates, i.e. the component was rebuilt wholesale across this build boundary and carries NO isolable changed leaf. This pair is build-bounded terminal for changed-leaf attribution: do not re-run the same standalone diff. Re-open only on an adjacent build pair whose changed set drops to at most 24 nameable functions, or with an independent source/advisory anchor."

func TestConcreteTargetTokenRejectsUntransportableScrape(t *testing.T) {
	for _, tc := range []struct {
		name      string
		token     string
		component string
	}{
		{"cups prose scrape", cupsProseTargetImageScrape, "CUPS"},
		// The command-carrier fast path admits /usr/sbin/<name> on its prefix
		// alone, so the guard must sit ahead of it, not only behind it.
		{"carrier-shaped comma token", "/usr/sbin/cupsd,/usr/sbin/cups-exec", "CUPS"},
		{"newline-joined token", "/usr/sbin/cupsd\n/usr/libexec/cups", "CUPS"},
	} {
		if appleCVEConcreteTargetTokenForComponent(tc.token, tc.component) {
			t.Fatalf("%s: untransportable token admitted as a target image", tc.name)
		}
	}
}

// Opposite edge: the guard must not shrink real coverage. Every one of these is
// a legitimate Apple image path, including the interior-space bundle paths the
// whole-line extractor exists to preserve.
func TestConcreteTargetTokenKeepsRealAppleImages(t *testing.T) {
	for _, token := range []string{
		"/usr/sbin/cupsd",
		"/System/Library/PrivateFrameworks/PrintingPrivate.framework/Versions/A/PrintUITool",
		"/System/Library/PrivateFrameworks/PrintKit.framework/Versions/A/XPCServices/com.apple.PrintKit.PrinterTool.xpc/Contents/MacOS/com.apple.PrintKit.PrinterTool",
		"/System/Library/CoreServices/Applications/Screen Sharing.app/Contents/MacOS/Screen Sharing",
		"/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
		"com.apple.AppleSystemPolicy",
		"com.apple.security.quarantine",
	} {
		if !appleCVEConcreteTargetTokenForComponent(token, "CUPS") {
			t.Fatalf("real Apple image path rejected: %q", token)
		}
	}
}

func TestTargetImageOverrideKeepsNamedKernelFileset(t *testing.T) {
	if err := validateAppleCVETargetImageOverride([]string{"com.apple.AppleSystemPolicy"}); err != nil {
		t.Fatalf("named native fileset rejected: %v", err)
	}
	for _, token := range []string{
		"com.apple.",
		"com.apple.AppleSystemPolicy,stale prose",
		"com.apple.AppleSystemPolicy/path",
	} {
		if validateAppleCVETargetImageOverride([]string{token}) == nil {
			t.Fatalf("malformed native fileset accepted: %q", token)
		}
	}
}

// The row-level chooser is what persists target_images on every re-mark, so the
// repair must reach it: the poisoned CUPS token set must reduce to the one real
// carrier rather than being dropped entirely or kept whole.
func TestPreferredConcreteTargetsDropsProseAndKeepsCarrier(t *testing.T) {
	got := preferredAppleCVEConcreteTargetsForComponent(
		[]string{"/usr/sbin/cupsd", cupsProseTargetImageScrape}, "CUPS")
	if len(got) != 1 || got[0] != "/usr/sbin/cupsd" {
		t.Fatalf("target images not repaired: %#v", got)
	}
}

// The invariant the artifact path depends on: whatever the generator hashes must
// equal what parseDiffImagesFlag yields from the joined flag value it emits.
func TestDiffImagesFlagRoundTripsAdmittedTargets(t *testing.T) {
	admitted := preferredAppleCVEConcreteTargetsForComponent(
		[]string{"/usr/sbin/cupsd", cupsProseTargetImageScrape,
			"/System/Library/CoreServices/Applications/Screen Sharing.app/Contents/MacOS/Screen Sharing"}, "")
	if len(admitted) == 0 {
		t.Fatal("no target images admitted; round-trip claim would be vacuous")
	}
	back := parseDiffImagesFlag(strings.Join(admitted, ","))
	if len(back) != len(admitted) {
		t.Fatalf("transport is lossy: sent %#v, parsed %#v", admitted, back)
	}
	for i := range admitted {
		if back[i] != admitted[i] {
			t.Fatalf("transport reordered/mangled entry %d: %q -> %q", i, admitted[i], back[i])
		}
	}
}

// Must-still-fail guard: parseDiffImagesFlag is not being asserted as magically
// safe. A comma-bearing token IS re-split; the fix is that such a token can no
// longer reach the flag, not that the flag became lossless.
func TestDiffImagesFlagStillSplitsCommaBearingToken(t *testing.T) {
	back := parseDiffImagesFlag(strings.Join([]string{cupsProseTargetImageScrape}, ","))
	if len(back) < 2 {
		t.Fatalf("expected the comma-joined transport to re-split a comma-bearing token, got %#v", back)
	}
}
