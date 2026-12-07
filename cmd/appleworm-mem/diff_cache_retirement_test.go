package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeDiffRetirementFixture(t *testing.T, path string, scoped bool) {
	t.Helper()
	if err := os.WriteFile(path, []byte("[]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sidecar, err := json.Marshal(diffCacheSidecar{
		ImagesExplicitlyScoped: scoped,
		OldCache:               "/cache/old",
		NewCache:               "/cache/new",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sidecar", sidecar, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRetireSupersededDefaultDiffCachesRemovesOnlySamePairDefaults(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "23E246__23E254__arm64e__current.json")
	staleDefault := filepath.Join(dir, "23E246__23E254__arm64e__stale.json")
	scopedSamePair := filepath.Join(dir, "23E246__23E254__arm64e__scoped.json")
	neighborPair := filepath.Join(dir, "23E254__23F77__arm64e__neighbor.json")
	for path, scoped := range map[string]bool{
		current:        false,
		staleDefault:   false,
		scopedSamePair: true,
		neighborPair:   false,
	} {
		writeDiffRetirementFixture(t, path, scoped)
	}

	if err := retireSupersededDefaultDiffCaches(current); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleDefault); !os.IsNotExist(err) {
		t.Fatalf("stale default cache still exists: %v", err)
	}
	if _, err := os.Stat(staleDefault + ".sidecar"); !os.IsNotExist(err) {
		t.Fatalf("stale default sidecar still exists: %v", err)
	}
	for _, path := range []string{current, scopedSamePair, neighborPair} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("cache %s must remain: %v", filepath.Base(path), err)
		}
	}
}

func TestRetireSupersededDefaultDiffCachesPreservesUnknownScope(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "23E246__23E254__arm64e__current.json")
	unknown := filepath.Join(dir, "23E246__23E254__arm64e__unknown.json")
	writeDiffRetirementFixture(t, current, false)
	if err := os.WriteFile(unknown, []byte("[]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := retireSupersededDefaultDiffCaches(current); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("cache with unknown scope must remain: %v", err)
	}
}

func TestRetireSupersededDefaultDiffCachesPreservesDifferentCacheInputs(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "23E246__23E254__arm64e__current.json")
	otherInputs := filepath.Join(dir, "23E246__23E254__arm64e__other.json")
	writeDiffRetirementFixture(t, current, false)
	writeDiffRetirementFixture(t, otherInputs, false)
	for path, sidecar := range map[string]diffCacheSidecar{
		current:     {OldCache: "/ios/old", NewCache: "/ios/new"},
		otherInputs: {OldCache: "/ipados/old", NewCache: "/ipados/new"},
	} {
		raw, err := json.Marshal(sidecar)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".sidecar", raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := retireSupersededDefaultDiffCaches(current); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(otherInputs); err != nil {
		t.Fatalf("same filename prefix with different cache inputs must remain: %v", err)
	}
}
