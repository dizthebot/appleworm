package main

import (
	"path/filepath"
	"testing"
)

// writeVariantChainManifest seeds the typed build -> version chain the readiness
// gate treats as authoritative. Builds/versions come from the fixture, never
// from a hardcoded host list.
func writeVariantChainManifest(t *testing.T, body string) {
	t.Helper()
	manifest := filepath.Join(t.TempDir(), "macos_variant_targets.json")
	writeTestFile(t, manifest, body)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
}

const variantChainFixture = `[
	{"version":"26.4","build":"25E246"},
	{"version":"26.3.2","build":"25D2140"}
]`

// RED before the build-identity fix: a generated lead artifact labelled its
// 25D2140 side "26.3" while the typed manifest assigns 25D2140 to 26.3.2. The
// readiness map harvested the prose, so every macOS 26.3 row was advertised as
// variant-diff cache-ready even though no 26.2 -> 26.3 pair was ever staged.
func TestVariantCacheVersionsPrefersManifestBuildIdentityOverArtifactProse(t *testing.T) {
	writeVariantChainManifest(t, variantChainFixture)

	versions := appleCVEVariantCacheVersions([]byte(`{"old_version":"26.2 (25C56)","new_version":"26.3 (25D2140)"}`))

	if versions["26.3"] {
		t.Fatalf("mislabelled artifact still advertises 26.3 readiness: %v", versions)
	}
	if !versions["26.3.2"] {
		t.Fatalf("manifest build identity 25D2140=26.3.2 not applied: %v", versions)
	}
	// 25C56 is absent from the manifest, so its declared version must survive:
	// correcting only what the manifest knows is what keeps this fail-open.
	if !versions["26.2"] {
		t.Fatalf("unknown build 25C56 must keep its declared version: %v", versions)
	}
}

// Opposite edge 1: a CORRECTLY labelled artifact must keep resolving exactly as
// before. The fix must not disturb neighbouring valid readiness.
func TestVariantCacheVersionsKeepsCorrectlyLabelledArtifact(t *testing.T) {
	writeVariantChainManifest(t, variantChainFixture)

	versions := appleCVEVariantCacheVersions([]byte(`{"old_version":"26.3.2 (25D2140)","new_version":"26.4 (25E246)"}`))

	if !versions["26.3.2"] || !versions["26.4"] {
		t.Fatalf("correct labels must survive untouched: %v", versions)
	}
	if len(versions) != 2 {
		t.Fatalf("correct labels must not gain versions: %v", versions)
	}
}

// Opposite edge 2: an unreadable manifest is unobservable, never evidence. Every
// declared version must survive so a host missing the chain file cannot mass-park
// the matrix.
func TestVariantCacheVersionsFailsOpenWhenManifestUnreadable(t *testing.T) {
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(t.TempDir(), "absent.json"))

	versions := appleCVEVariantCacheVersions([]byte(`{"old_version":"26.2 (25C56)","new_version":"26.3 (25D2140)"}`))

	if !versions["26.2"] || !versions["26.3"] {
		t.Fatalf("unreadable manifest must keep declared versions: %v", versions)
	}
}

// Opposite edge 3: a bare version label carries no build identity, so there is
// nothing authoritative to correct against and it must pass through.
func TestVariantCacheVersionsKeepsLabelsWithoutBuildIdentity(t *testing.T) {
	writeVariantChainManifest(t, variantChainFixture)

	versions := appleCVEVariantCacheVersions([]byte(`{"version":"26.3"}`))

	if !versions["26.3"] {
		t.Fatalf("build-less label must pass through: %v", versions)
	}
}

// The exact-version helper is the call the readiness predicate makes, so the
// correction has to bite there too, not only in the raw map.
func TestVariantCacheHasExactVersionUsesBuildIdentity(t *testing.T) {
	writeVariantChainManifest(t, variantChainFixture)

	data := []byte(`{"new_version":"26.3 (25D2140)"}`)
	if appleCVEVariantCacheHasExactVersion(data, "26.3") {
		t.Fatal("mislabelled artifact must not satisfy an exact 26.3 readiness probe")
	}
	if !appleCVEVariantCacheHasExactVersion(data, "26.3.2") {
		t.Fatal("exact probe must accept the manifest-authoritative 26.3.2")
	}
}
