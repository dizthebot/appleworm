package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVariantMaterializeResolvesCachesWithoutRunningDiff(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "ipsw"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	oldCache := writeCacheSet(t, filepath.Join(tmp, "old", "25F71__MacOS"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 32,
	})
	newCache := writeCacheSet(t, filepath.Join(tmp, "new", "25F84__MacOS"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 64,
	})
	writeCacheSetProvenance(t, oldCache, "25F71")
	writeCacheSetProvenance(t, newCache, "25F84")

	var out bytes.Buffer
	got, err := runVariantMaterializeOptions(diffCommandOptions{
		OldVersion: "26.5",
		NewVersion: "26.5.2",
		OldBuild:   "25F71",
		NewBuild:   "25F84",
		Platform:   "macos",
		WorkDir:    tmp,
		DyldArch:   "arm64e",
		Timeout:    time.Second,
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if got.OldCache != oldCache || got.NewCache != newCache {
		t.Fatalf("resolved caches = %q -> %q, want %q -> %q", got.OldCache, got.NewCache, oldCache, newCache)
	}
	if !got.CacheProvenanceComplete || got.OldCacheSetManifestSHA256 == "" || got.NewCacheSetManifestSHA256 == "" {
		t.Fatalf("materialized cache provenance incomplete: %+v", got)
	}
	var decoded variantMaterializeResult
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("materialize output is not JSON: %v\n%s", err, out.String())
	}
	if decoded.OldBuild != "25F71" || decoded.NewBuild != "25F84" || !decoded.CacheProvenanceComplete {
		t.Fatalf("unexpected JSON materialize result: %+v", decoded)
	}
}
