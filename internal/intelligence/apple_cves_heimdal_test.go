package intelligence

import (
	"reflect"
	"testing"
)

// RED before fix: the Heimdal component mapped to ONE carrier,
// /System/Library/PrivateFrameworks/Heimdal.framework/Heimdal. On the runtime
// host that path has no on-disk Mach-O at all (Versions/A/ carries only
// Resources/ and _CodeSignature/; the dylib is dyld-shared-cache resident), and
// the advisory's actual entry point ___ApplePrivate_gss_unwrap_iov is an export
// of the DISTINCT GSS.framework image. A row mapped that way can never be
// staged, and a diff scoped to Heimdal alone reports a false no-function-delta
// for a fix that lives in GSS.
func TestHeimdalComponentMapsToGSSAndHeimdalCarriers(t *testing.T) {
	targets := TargetImagesForAppleComponent("Heimdal", "An out-of-bounds read was addressed with improved bounds checking.")
	want := []string{
		"/System/Library/Frameworks/GSS.framework/Versions/A/GSS",
		"/System/Library/PrivateFrameworks/Heimdal.framework/Versions/A/Heimdal",
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Heimdal component targets=%+v, want %+v", targets, want)
	}
}

// RED before fix: the backfill widen predicate compares the stored carrier to the
// mapper's output with EXACT string equality, so the path form decides whether a row
// widens. Rows ingested before the Heimdal mapper was corrected carry the legacy BARE
// framework-main spelling /System/Library/PrivateFrameworks/Heimdal.framework/Heimdal
// (no Versions/A leg, the form every other legacy mapper emitted). The corrected
// mapper now emits the Versions/A spelling, so stored != supported, and
// appleCVENarrowedDerivedCarrier refuses the row: the six CVE-2026-86942 rows stayed
// on Heimdal-only scope and the diff lane kept missing the GSS leaf that holds the fix.
//
// Both spellings address the SAME dyld-shared-cache image (expandDyldImageCandidates
// already treats them as one), so the widen must be path-form agnostic.
func TestAppleCVENarrowedDerivedCarrierTreatsBareFrameworkMainAsSameImage(t *testing.T) {
	const impact = "An out-of-bounds read was addressed with improved bounds checking."
	legacyBare := []string{"/System/Library/PrivateFrameworks/Heimdal.framework/Heimdal"}
	row := AppleCVEMatrixRow{
		Component:    "Heimdal",
		Impact:       impact,
		TargetImages: legacyBare,
		Status:       "needs-diff",
	}
	if !appleCVENarrowedDerivedCarrier(row) {
		t.Fatal("legacy bare-framework-main carrier must widen to the corrected GSS+Heimdal set")
	}

	// The widened set must be the mapper's output, and must name the GSS leaf.
	// And the bare form must still be recognized as supported (otherwise the
	// curated-carrier guard would abort on it).
	supported := TargetImagesForAppleComponent("Heimdal", impact+" ")
	if len(supported) == 0 {
		t.Fatal("Heimdal component mapper produced no carrier")
	}
	for _, img := range legacyBare {
		found := false
		for _, s := range supported {
			if appleCVEImageCanonicalKey(img) == appleCVEImageCanonicalKey(s) {
				found = true
			}
		}
		if !found {
			t.Fatalf("bare form %q not recognized as supported", img)
		}
	}

	// A genuinely curated carrier (unsupported image) must still abort the widen.
	curated := AppleCVEMatrixRow{
		Component:    "Heimdal",
		Impact:       impact,
		TargetImages: append(append([]string(nil), legacyBare...), "/usr/libexec/timed"),
		Status:       "needs-diff",
	}
	if appleCVENarrowedDerivedCarrier(curated) {
		t.Fatal("curated carrier holding an unsupported image must not widen")
	}
}
