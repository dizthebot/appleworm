package variantdiff

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const (
	onDiskCarrier = "/System/Library/PrivateFrameworks/SyncServicesUI.framework/Versions/A/Resources/syncuid.app/Contents/MacOS/syncuid"
	cacheCarrier  = "/System/Library/PrivateFrameworks/SyncServices.framework/Versions/A/SyncServices"
)

func resolverFor(images ...string) func(string) bool {
	set := normalizedImageSet(images)
	return func(image string) bool { return set[normalizeImageKey(image)] }
}

// RED case: the measured CVE-2026-28924 shape. A scoped diff whose cache-resident
// images are byte-identical and whose only real carrier is an on-disk Mach-O that
// was never staged must NOT be able to report a clean negative.
func TestScopedRunWithUnresolvedOnDiskCarrierIsPartialAdmission(t *testing.T) {
	adm := classifyImageAdmission(
		[]string{cacheCarrier, onDiskCarrier},
		resolverFor(cacheCarrier),
		resolverFor(), // component tree empty on both sides
	)
	if want := []string{onDiskCarrier}; !reflect.DeepEqual(adm.Unresolved, want) {
		t.Fatalf("unresolved = %v, want %v", adm.Unresolved, want)
	}
	if adm.Complete() {
		t.Fatal("admission with an unresolved requested image must not be complete")
	}
	if got := adm.CompletionStatus(true, false); got != CompletionStatusPartialImages {
		t.Fatalf("scoped completion status = %q, want %q", got, CompletionStatusPartialImages)
	}
}

// Opposite edge 1: the same scoped image set, but the component tree IS staged.
// Every requested image was read, so an empty lead set is a genuine negative and
// the row must still be markable as diffed.
func TestScopedRunWithStagedComponentIsComplete(t *testing.T) {
	adm := classifyImageAdmission(
		[]string{cacheCarrier, onDiskCarrier},
		resolverFor(cacheCarrier),
		resolverFor(onDiskCarrier),
	)
	if len(adm.Unresolved) != 0 {
		t.Fatalf("unresolved = %v, want none", adm.Unresolved)
	}
	if adm.ResolvedCount() != 2 || !adm.Complete() {
		t.Fatalf("resolved=%d complete=%v, want 2/true", adm.ResolvedCount(), adm.Complete())
	}
	if got := adm.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("completion status = %q, want %q", got, CompletionStatusComplete)
	}
}

// Opposite edge 2: the built-in default image set is broad best-effort coverage,
// not a coverage claim. Holding it to full admission would mark essentially every
// unscoped run partial and destroy lead caching, so an unscoped run stays complete.
func TestUnscopedDefaultRunWithMissingImagesStaysComplete(t *testing.T) {
	adm := classifyImageAdmission(
		append([]string{cacheCarrier}, defaultIPSWTargetImages...),
		resolverFor(cacheCarrier),
		resolverFor(),
	)
	if len(adm.Unresolved) == 0 {
		t.Fatal("fixture must leave default images unresolved")
	}
	if got := adm.CompletionStatus(false, false); got != CompletionStatusComplete {
		t.Fatalf("unscoped completion status = %q, want %q", got, CompletionStatusComplete)
	}
	if got := adm.CompletionStatus(true, false); got != CompletionStatusPartialImages {
		t.Fatalf("same admission scoped = %q, want %q", got, CompletionStatusPartialImages)
	}
}

// A framework requested by its bare bundle path resolves through the expanded
// install-name candidates, so candidate-spelling drift can never be reported as
// missing input.
func TestAdmissionAcceptsExpandedFrameworkCandidate(t *testing.T) {
	requested := "/System/Library/PrivateFrameworks/SyncServices.framework"
	adm := classifyImageAdmission(
		[]string{requested},
		resolverFor("/System/Library/PrivateFrameworks/SyncServices.framework/Versions/A/SyncServices"),
		resolverFor(),
	)
	if len(adm.Unresolved) != 0 {
		t.Fatalf("unresolved = %v, want none", adm.Unresolved)
	}
	if want := []string{requested}; !reflect.DeepEqual(adm.ResolvedDSC, want) {
		t.Fatalf("resolved_dsc = %v, want %v", adm.ResolvedDSC, want)
	}
}

// An empty request carries no coverage claim and must never read as complete
// coverage.
func TestEmptyRequestIsNotComplete(t *testing.T) {
	if classifyImageAdmission(nil, resolverFor(), resolverFor()).Complete() {
		t.Fatal("empty admission must not be complete")
	}
}

// runImageAdmission must credit images the LC_UUID pre-gate dropped: those were
// read on BOTH sides, which is how the gate concluded they were equal.
func TestRunImageAdmissionCreditsUUIDDroppedImages(t *testing.T) {
	adm := runImageAdmission(
		[]string{cacheCarrier},
		map[string]bool{normalizeImageKey(cacheCarrier): true},
		nil, nil, "", "",
	)
	if !adm.Complete() {
		t.Fatalf("uuid-dropped image must count as read; unresolved=%v", adm.Unresolved)
	}
}

// A staged .app bundle carrier on both sides of a same-build no-op diff must be
// credited as resolved, so the run is complete rather than partial-image-admission.
func TestRunImageAdmissionCreditsStagedAppBundleOnSameBuildNoOp(t *testing.T) {
	dir := t.TempDir()
	image := "/System/Applications/System Settings.app/Contents/MacOS/System Settings"
	cache := filepath.Join(dir, "old", "25G76__MacOS", "dyld_shared_cache_arm64e")
	p := filepath.Join(componentTreeDirFromCachePath(cache), image)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte{0xcf, 0xfa, 0xed, 0xfe}, 0o644); err != nil {
		t.Fatal(err)
	}
	adm := runImageAdmission([]string{image}, nil, nil, nil, cache, cache)
	if !adm.Complete() {
		t.Fatalf("same-build app-bundle diff must be complete; admission=%#v", adm)
	}
	if got := adm.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("completion status = %q, want %q", got, CompletionStatusComplete)
	}
	if !reflect.DeepEqual(adm.ResolvedOnDisk, []string{image}) {
		t.Fatalf("resolved on disk = %v, want %v", adm.ResolvedOnDisk, []string{image})
	}
}

// ...and must credit images that produced fingerprints on BOTH sides.
func TestRunImageAdmissionCreditsFingerprintedImages(t *testing.T) {
	// Use a staged (build-scoped) cache path so the standalone resolver reads the
	// staged component tree instead of falling back to the live filesystem, where
	// the real syncuid binary exists on any macOS host.
	staged := filepath.Join(t.TempDir(), "25F71__MacOS", "dyld_shared_cache_arm64e")
	fns := []IPSWFunctionFingerprint{{Image: cacheCarrier, Symbol: "_x"}}
	adm := runImageAdmission([]string{cacheCarrier, onDiskCarrier}, nil, fns, fns, staged, staged)
	if want := []string{cacheCarrier}; !reflect.DeepEqual(adm.ResolvedDSC, want) {
		t.Fatalf("resolved_dsc = %v, want %v", adm.ResolvedDSC, want)
	}
	if want := []string{onDiskCarrier}; !reflect.DeepEqual(adm.Unresolved, want) {
		t.Fatalf("unresolved = %v, want %v", adm.Unresolved, want)
	}
}

// A carrier readable on only ONE side was never compared: crediting it would
// reproduce the silent empty result this record exists to expose (syncuid is
// staged for 25E253 and missing from the 25F71 component tree).
func TestRunImageAdmissionRejectsOneSidedResolution(t *testing.T) {
	staged := filepath.Join(t.TempDir(), "25F71__MacOS", "dyld_shared_cache_arm64e")
	fns := []IPSWFunctionFingerprint{{Image: cacheCarrier, Symbol: "_x"}}
	adm := runImageAdmission([]string{cacheCarrier}, nil, fns, nil, staged, staged)
	if want := []string{cacheCarrier}; !reflect.DeepEqual(adm.Unresolved, want) {
		t.Fatalf("unresolved = %v, want %v", adm.Unresolved, want)
	}
	if adm.CompletionStatus(true, false) != CompletionStatusPartialImages {
		t.Fatal("a one-sided image must make a scoped run partial")
	}
}

func TestChangedImageWithoutFingerprintsIsNotComplete(t *testing.T) {
	image := cacheCarrier
	adm := runImageAdmission([]string{image}, map[string]bool{normalizeImageKey(image): true}, nil, nil, "", "")
	adm.MarkFingerprintGaps([]string{image}, nil, nil)
	if got := adm.CompletionStatus(true, false); got != CompletionStatusFingerprintEmpty {
		t.Fatalf("completion status = %q, want fingerprint-empty-side", got)
	}
	if got := adm.CompletionStatus(false, false); got != CompletionStatusComplete {
		t.Fatalf("default broad-scope completion status = %q", got)
	}
	if len(adm.FingerprintEmpty) != 1 || adm.OldFingerprintCount != 0 || adm.NewFingerprintCount != 0 {
		t.Fatalf("missing per-side evidence: %+v", adm)
	}
}

func TestUnchangedImageNeedsNoFingerprints(t *testing.T) {
	image := cacheCarrier
	adm := runImageAdmission([]string{image}, map[string]bool{normalizeImageKey(image): true}, nil, nil, "", "")
	adm.MarkFingerprintGaps(nil, nil, nil) // UUID pre-gate dropped an unchanged image.
	if got := adm.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("unchanged image completion status = %q", got)
	}
}

func TestChangedImageWithBothFingerprintsIsComplete(t *testing.T) {
	image := cacheCarrier
	oldFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_old"}}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_new"}}
	adm := runImageAdmission([]string{image}, nil, oldFns, newFns, "", "")
	adm.MarkFingerprintGaps([]string{image}, oldFns, newFns)
	adm.MarkFunctionDeltas([]string{image}, 1)
	if got := adm.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("fingerprinted image completion status = %q", got)
	}
}

func TestRecompiledImageWithZeroFunctionDeltasIsNotComplete(t *testing.T) {
	image := cacheCarrier
	oldFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_same"}}
	adm := runImageAdmission([]string{image}, nil, oldFns, oldFns, "", "")
	adm.MarkFingerprintGaps([]string{image}, oldFns, oldFns)
	adm.MarkFunctionDeltas([]string{image}, 0)
	if got := adm.CompletionStatus(true, false); got != CompletionStatusNoFunctionDelta {
		t.Fatalf("zero function delta completion status = %q", got)
	}
	adm.MarkFunctionDeltas(nil, 0) // byte-identical UUID image was dropped
	if got := adm.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("unchanged image completion status = %q", got)
	}
}

func TestScopedChangedImageWithAllDeltasFilteredIsNotComplete(t *testing.T) {
	image := cacheCarrier
	fns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_candidate"}}
	adm := runImageAdmission([]string{image}, nil, fns, fns, "", "")
	adm.MarkFingerprintGaps([]string{image}, fns, fns)
	adm.MarkFunctionDeltas([]string{image}, 3)
	adm.MarkQualifiedLeads([]string{image}, 0)
	if got := adm.CompletionStatus(true, false); got != CompletionStatusNoQualifiedLeads {
		t.Fatalf("all-filtered completion status = %q", got)
	}
	adm.MarkQualifiedLeads([]string{image}, 1)
	if got := adm.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("surviving lead completion status = %q", got)
	}
	if got := adm.CompletionStatus(false, false); got != CompletionStatusComplete {
		t.Fatalf("unscoped best-effort completion status = %q", got)
	}
}
