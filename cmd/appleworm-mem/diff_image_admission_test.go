package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

const admissionCarrier = "/System/Library/PrivateFrameworks/SyncServicesUI.framework/Versions/A/Resources/syncuid.app/Contents/MacOS/syncuid"

func partialAdmission() variantdiff.ImageAdmission {
	return variantdiff.ImageAdmission{
		Requested:   []string{admissionCarrier, "/usr/lib/libFoo.dylib"},
		ResolvedDSC: []string{"/usr/lib/libFoo.dylib"},
		Unresolved:  []string{admissionCarrier},
	}
}

// RED: a scoped run that never read one of its requested images must not write
// completion_status "complete", because an empty lead set from it is missing
// input rather than a clean negative.
func TestWithImageAdmissionMarksScopedPartialRun(t *testing.T) {
	spec := withImageAdmission(diffCacheSidecar{LeadCount: 0}, partialAdmission(), true, false)
	if spec.CompletionStatus != variantdiff.CompletionStatusPartialImages {
		t.Fatalf("completion_status = %q, want %q", spec.CompletionStatus, variantdiff.CompletionStatusPartialImages)
	}
	if len(spec.ImagesUnresolved) != 1 || spec.ImagesUnresolved[0] != admissionCarrier {
		t.Fatalf("images_unresolved = %v, want [%s]", spec.ImagesUnresolved, admissionCarrier)
	}
	if !spec.ImagesExplicitlyScoped {
		t.Fatal("images_explicitly_scoped must be recorded")
	}
	// Must-still-fail: a partially admitted cache may never be served as current.
	if diffCacheCurrent(spec, spec) {
		t.Fatal("a partial-image-admission sidecar must never satisfy the cache-currency gate")
	}
}

// Opposite edge: an unscoped run over the broad built-in image set keeps
// reporting complete, so normal lead caching is not regressed.
func TestWithImageAdmissionKeepsUnscopedRunComplete(t *testing.T) {
	spec := withImageAdmission(diffCacheSidecar{LeadCount: 0}, partialAdmission(), false, false)
	if spec.CompletionStatus != variantdiff.CompletionStatusComplete {
		t.Fatalf("completion_status = %q, want %q", spec.CompletionStatus, variantdiff.CompletionStatusComplete)
	}
	if len(spec.ImagesUnresolved) != 1 {
		t.Fatalf("unresolved images must still be recorded for observability, got %v", spec.ImagesUnresolved)
	}
}

// Opposite edge: a scoped run that read everything stays complete and stays
// cacheable.
func TestWithImageAdmissionKeepsFullyAdmittedScopedRunComplete(t *testing.T) {
	adm := variantdiff.ImageAdmission{
		Requested:      []string{admissionCarrier},
		ResolvedOnDisk: []string{admissionCarrier},
	}
	spec := withImageAdmission(diffCacheSidecar{LeadCount: 0}, adm, true, false)
	if spec.CompletionStatus != variantdiff.CompletionStatusComplete {
		t.Fatalf("completion_status = %q, want %q", spec.CompletionStatus, variantdiff.CompletionStatusComplete)
	}
	if !spec.FingerprintEvidenceRecorded {
		t.Fatal("fresh scoped sidecar must record fingerprint comparison evidence")
	}
}

func TestLegacyScopedZeroLeadSidecarCannotClaimComplete(t *testing.T) {
	legacy := writeSidecar(t, "leads.json.sidecar", map[string]any{
		"lead_count":               0,
		"completion_status":        variantdiff.CompletionStatusComplete,
		"images_explicitly_scoped": true,
		"images_requested":         []string{admissionCarrier},
	})
	if reason := appleCVEDiffSidecarAdmissionBlocker(legacy); !strings.Contains(reason, "missing fingerprint comparison evidence") {
		t.Fatalf("legacy false-complete sidecar blocker = %q", reason)
	}
	current := diffCacheSidecar{
		SpecHash: "same", CompletionStatus: variantdiff.CompletionStatusComplete,
		ImagesExplicitlyScoped: true, CacheProvenanceComplete: true,
		OldCache: "old", NewCache: "new", OldCacheSetManifestSHA256: "oldhash", NewCacheSetManifestSHA256: "newhash",
	}
	if diffCacheCurrent(current, current) {
		t.Fatal("legacy scoped sidecar must not be current")
	}
	current.FingerprintEvidenceRecorded = true
	if !diffCacheCurrent(current, current) {
		t.Fatal("fresh scoped sidecar with matching provenance must be current")
	}
}

func TestWithImageAdmissionRejectsFingerprintEmptySide(t *testing.T) {
	adm := variantdiff.ImageAdmission{
		Requested:           []string{admissionCarrier},
		ResolvedDSC:         []string{admissionCarrier},
		FingerprintEmpty:    []string{admissionCarrier},
		OldFingerprintCount: 0,
		NewFingerprintCount: 4,
	}
	spec := withImageAdmission(diffCacheSidecar{LeadCount: 0}, adm, true, false)
	if spec.CompletionStatus != variantdiff.CompletionStatusFingerprintEmpty || len(spec.ImagesFingerprintEmpty) != 1 || spec.NewFingerprintCount != 4 {
		t.Fatalf("fingerprint gap not preserved in sidecar: %+v", spec)
	}
	if diffCacheCurrent(spec, spec) {
		t.Fatal("fingerprint-empty sidecar must not be served as current")
	}
}

func TestWithImageAdmissionRejectsAllFilteredDeltas(t *testing.T) {
	adm := variantdiff.ImageAdmission{
		Requested: []string{admissionCarrier}, ResolvedDSC: []string{admissionCarrier},
		OldFingerprintCount: 2, NewFingerprintCount: 2,
		FunctionDeltaCount: 3, NoQualifiedLeads: true,
	}
	spec := withImageAdmission(diffCacheSidecar{LeadCount: 0}, adm, true, false)
	if spec.CompletionStatus != variantdiff.CompletionStatusNoQualifiedLeads || !spec.NoQualifiedLeads || spec.FunctionDeltaCount != 3 {
		t.Fatalf("all-filtered delta sidecar = %+v", spec)
	}
}

func writeSidecar(t *testing.T, name string, spec map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// RED: `apple-cves mark -status diffed` against a partially admitted, zero-lead
// diff artifact must be refused. This is the structural stop for the rot class:
// the row goes back to missing-input instead of being retired on an empty [].
func TestMarkDiffedRefusedForPartialImageAdmission(t *testing.T) {
	sidecar := writeSidecar(t, "leads.json.sidecar", map[string]any{
		"lead_count":        0,
		"completion_status": variantdiff.CompletionStatusPartialImages,
		"images_unresolved": []string{admissionCarrier},
	})
	reason := appleCVEDiffSidecarAdmissionBlocker(sidecar)
	if reason == "" {
		t.Fatal("partial-image-admission sidecar with zero leads must block a diffed mark")
	}
	if !strings.Contains(reason, admissionCarrier) {
		t.Fatalf("blocker reason must name the unresolved image, got %q", reason)
	}
	err := validateAppleCVEMarkEvidenceTyped("diffed", sidecar, "apple-cve-cve-2026-28924-macos-26-5-sync-services", "", []string{admissionCarrier}, "")
	if err == nil || !strings.Contains(err.Error(), "missing input") {
		t.Fatalf("mark validation error = %v, want a missing-input refusal", err)
	}
}

// Opposite edge 1: a COMPLETE zero-lead diff is a genuine negative and must
// still be markable as diffed.
func TestMarkDiffedAllowedForCompleteZeroLeadDiff(t *testing.T) {
	sidecar := writeSidecar(t, "leads.json.sidecar", map[string]any{
		"lead_count":        0,
		"completion_status": variantdiff.CompletionStatusComplete,
	})
	if reason := appleCVEDiffSidecarAdmissionBlocker(sidecar); reason != "" {
		t.Fatalf("complete zero-lead diff must not be blocked, got %q", reason)
	}
	if err := validateAppleCVEMarkEvidenceTyped("diffed", sidecar, "lead", "", []string{admissionCarrier}, ""); err != nil {
		t.Fatalf("complete zero-lead diff must remain markable, got %v", err)
	}
}

// Opposite edge 2: a partially admitted run that STILL produced leads carries
// real signal for the images it did read, so it is not blocked.
func TestMarkDiffedAllowedWhenPartialRunStillProducedLeads(t *testing.T) {
	sidecar := writeSidecar(t, "leads.json.sidecar", map[string]any{
		"lead_count":        4,
		"completion_status": variantdiff.CompletionStatusPartialImages,
		"images_unresolved": []string{admissionCarrier},
	})
	if reason := appleCVEDiffSidecarAdmissionBlocker(sidecar); reason != "" {
		t.Fatalf("partial run with leads must not be blocked, got %q", reason)
	}
}

// Opposite edge 3: legacy sidecars written before per-image admission existed
// carry no completion_status and must not be retroactively blocked.
func TestMarkDiffedAllowedForLegacySidecarWithoutStatus(t *testing.T) {
	sidecar := writeSidecar(t, "leads.json.sidecar", map[string]any{"lead_count": 0})
	if reason := appleCVEDiffSidecarAdmissionBlocker(sidecar); reason != "" {
		t.Fatalf("legacy sidecar must not be blocked, got %q", reason)
	}
}

func TestMarkDiffedRefusedForSidecarFilenameCacheBuildMismatch(t *testing.T) {
	tmp := t.TempDir()
	oldCache := writeCacheSet(t, filepath.Join(tmp, "old", "25D2140__MacOS"), "dyld_shared_cache_arm64e", map[string]int{"dyld_shared_cache_arm64e": 16})
	newCache := writeCacheSet(t, filepath.Join(tmp, "new", "25E246__MacOS"), "dyld_shared_cache_arm64e", map[string]int{"dyld_shared_cache_arm64e": 16})
	sidecar := writeSidecar(t, "26A5416b__26A5421a__arm64e__0abae7bb.json.sidecar", map[string]any{
		"lead_count":                4,
		"completion_status":         variantdiff.CompletionStatusComplete,
		"cache_provenance_complete": true,
		"old_cache":                 oldCache,
		"new_cache":                 newCache,
	})
	reason := appleCVEDiffSidecarAdmissionBlocker(sidecar)
	if !strings.Contains(reason, "filename/cache build mismatch") || !strings.Contains(reason, "26A5416b->26A5421a") || !strings.Contains(reason, "25D2140->25E246") {
		t.Fatalf("mismatched filename/cache identities must block admission with both pairs named, got %q", reason)
	}
}

func TestMarkDiffedAllowsMatchingOrUnobservableSidecarBuildIdentity(t *testing.T) {
	tmp := t.TempDir()
	oldCache := writeCacheSet(t, filepath.Join(tmp, "old", "25D2140__MacOS"), "dyld_shared_cache_arm64e", map[string]int{"dyld_shared_cache_arm64e": 16})
	newCache := writeCacheSet(t, filepath.Join(tmp, "new", "25E246__MacOS"), "dyld_shared_cache_arm64e", map[string]int{"dyld_shared_cache_arm64e": 16})
	matching := writeSidecar(t, "25D2140__25E246__arm64e__0abae7bb.json.sidecar", map[string]any{
		"completion_status":         variantdiff.CompletionStatusComplete,
		"cache_provenance_complete": true,
		"old_cache":                 oldCache,
		"new_cache":                 newCache,
	})
	if reason := appleCVEDiffSidecarAdmissionBlocker(matching); reason != "" {
		t.Fatalf("matching filename/cache identities must remain admissible, got %q", reason)
	}
	legacy := writeSidecar(t, "26A5416b__26A5421a__arm64e__legacy.json.sidecar", map[string]any{
		"completion_status": variantdiff.CompletionStatusComplete,
	})
	if reason := appleCVEDiffSidecarAdmissionBlocker(legacy); reason != "" {
		t.Fatalf("legacy sidecar with unobservable cache identity must not be retroactively rejected, got %q", reason)
	}
}

func TestMarkKernelDiffedRequiresStructuredXNUCoreSection(t *testing.T) {
	kextOnly := filepath.Join(t.TempDir(), "kernel-diff.txt")
	if err := os.WriteFile(kextOnly, []byte("# appleworm-kernel-variant-diff\n+64 64->128 apfs _leaf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := validateAppleCVEMarkEvidenceTyped("diffed", kextOnly, "lead", "Kernel", []string{"com.apple.kernel"}, "")
	if err == nil || !strings.Contains(err.Error(), "XNU-core") {
		t.Fatalf("kext-only kernel evidence error = %v, want XNU-core refusal", err)
	}
	// A structured header whose every channel reads ZERO is a coverage gap, not a clean
	// negative: this is the artifact `apple-cve-cve-2026-64700-macos-26-6-kernel` was
	// marked `diffed` against while the inline-guard fix went unreported.
	if err := os.WriteFile(kextOnly, []byte(
		"# appleworm-kernel-variant-diff\n# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)\n"+
			"XNU_CORE_CALLSEQ_REGIONS_CHANGED=0\nXNU_CORE_REGION_GREW_TIGHT=0\n"+
			"XNU_CORE_UNRESOLVED_DELTA_REGIONS=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = validateAppleCVEMarkEvidenceTyped("diffed", kextOnly, "lead", "Kernel", []string{"com.apple.kernel"}, "")
	if err == nil || !strings.Contains(err.Error(), "XNU-core") {
		t.Fatalf("all-zero XNU-core counters admitted as coverage (err=%v); a zero on every channel means the differ found no kernel-level row", err)
	}

	// Opposite edge: a non-zero channel IS kernel-level coverage and must still be admitted.
	if err := os.WriteFile(kextOnly, []byte(
		"# appleworm-kernel-variant-diff\nXNU_CORE_CALLSEQ_REGIONS_CHANGED=0\nXNU_CORE_REGION_GREW_TIGHT=6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidenceTyped("diffed", kextOnly, "lead", "Kernel", []string{"com.apple.kernel"}, ""); err != nil {
		t.Fatalf("non-zero XNU-core growth channel rejected: %v", err)
	}

	// A ranked kernel body row alone is coverage, even with no counter line.
	if err := os.WriteFile(kextOnly, []byte(
		"# appleworm-kernel-variant-diff\n+228      76->304   kernel           _proc_getexecutablevnode\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidenceTyped("diffed", kextOnly, "lead", "Kernel", []string{"com.apple.kernel"}, ""); err != nil {
		t.Fatalf("ranked kernel body row rejected: %v", err)
	}

	// Must-still-fail: a LAYOUT-AMBIGUOUS extent measures the gap, not a body.
	if err := os.WriteFile(kextOnly, []byte(
		"# appleworm-kernel-variant-diff\n?98096    56->98152 kernel           _upl_dirty_page\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = validateAppleCVEMarkEvidenceTyped("diffed", kextOnly, "lead", "Kernel", []string{"com.apple.kernel"}, "")
	if err == nil || !strings.Contains(err.Error(), "XNU-core") {
		t.Fatalf("layout-ambiguous row admitted as kernel body coverage (err=%v)", err)
	}
}

// The sidecar path is derived from the evidence's leads-JSON reference, not from
// a hardcoded work-dir layout.
func TestDiffSidecarCandidatesDerivedFromLeadsJSONReference(t *testing.T) {
	got := appleCVEDiffSidecarCandidates("diff artifact work/variant-diff/leads/25E253__25F71__arm64e__bc0aa452.json shows no change")
	want := "work/variant-diff/leads/25E253__25F71__arm64e__bc0aa452.json.sidecar"
	found := false
	for _, c := range got {
		if c == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("candidates = %v, want to contain %q", got, want)
	}
}
