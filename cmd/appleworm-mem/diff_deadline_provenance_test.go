package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

func writeCacheSet(t *testing.T, dir, base string, sizes map[string]int) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, n := range sizes {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, base)
}

func writeCacheSetProvenance(t *testing.T, cache, build string) {
	t.Helper()
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	payload := map[string]string{
		"build":        build,
		"cache_sha256": hex.EncodeToString(sum[:]),
	}
	data, err := json.MarshalIndent(payload, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(cache+".appleworm-provenance.json", data, 0o640); err != nil {
		t.Fatal(err)
	}
}

// RED without the fix: variantdiff.Run returning (partialLeads, nil) on an
// already-expired budget was indistinguishable from a completed run, so the
// truncated result got cached and the CVE row marked diffed.
func TestDiffRunDeadlineExceededIgnoresNilRunError(t *testing.T) {
	expired, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-expired.Done()
	if !diffRunDeadlineExceeded(expired) {
		t.Fatal("expired budget must be classified deadline-exceeded even when Run returned no error")
	}
}

// Opposite edge: a live budget and an operator cancel must NOT be reported as
// budget exhaustion, or every ordinary run would refuse to write its cache.
func TestDiffRunDeadlineExceededOppositeEdges(t *testing.T) {
	live, cancelLive := context.WithTimeout(context.Background(), time.Hour)
	defer cancelLive()
	if diffRunDeadlineExceeded(live) {
		t.Fatal("a run still inside its budget must not be deadline-exceeded")
	}
	if diffRunDeadlineExceeded(context.Background()) {
		t.Fatal("an unbounded run (-deadline 0) must never be deadline-exceeded")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	<-canceled.Done()
	if diffRunDeadlineExceeded(canceled) {
		t.Fatal("SIGINT/cancel is not budget exhaustion and must stay distinguishable")
	}
}

func TestDiffDeadlineWatchdogReleasesPressureLock(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "pressure.lock")
	if os.Getenv("APPLEWORM_TEST_DIFF_WATCHDOG_CHILD") == "1" {
		lock = os.Getenv("APPLEWORM_TEST_DIFF_WATCHDOG_LOCK")
		release, err := acquirePressureLock(lock, true)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		startDiffDeadlineWatchdog(ctx, 50*time.Millisecond, func() {
			os.Stderr.WriteString("deadline-exceeded watchdog fired\n")
		}, func(code int) { os.Exit(code) })
		select {}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDiffDeadlineWatchdogReleasesPressureLock$")
	cmd.Env = append(os.Environ(), "APPLEWORM_TEST_DIFF_WATCHDOG_CHILD=1", "APPLEWORM_TEST_DIFF_WATCHDOG_LOCK="+lock)
	cmd.Dir = filepath.Dir(lock)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if err == nil || time.Since(start) > time.Second || !strings.Contains(string(out), "deadline-exceeded watchdog fired") {
		t.Fatalf("watchdog did not terminate blocked holder promptly: err=%v elapsed=%s out=%s", err, time.Since(start), out)
	}
	release, err := acquirePressureLock(lock, true)
	if err != nil {
		t.Fatalf("watchdog left pressure lock held: %v", err)
	}
	release()
}

// RED without the fix: the sidecar carried no cache identity at all, so a lead
// artifact could not be told apart from one produced by a different staged tree.
func TestWithCacheSetProvenancePinsBothCacheSets(t *testing.T) {
	tmp := t.TempDir()
	oldCache := writeCacheSet(t, filepath.Join(tmp, "old"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 32,
		"dyld_shared_cache_arm64e.02": 64,
		"unrelated_file":              8,
	})
	newCache := writeCacheSet(t, filepath.Join(tmp, "new"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 32,
	})
	spec := withCacheSetProvenance(diffCacheSidecar{}, variantdiff.Input{
		OldDyldCachePath: oldCache,
		NewDyldCachePath: newCache,
	})
	if !spec.CacheProvenanceComplete {
		t.Fatal("both cache sets resolved: provenance must be marked complete")
	}
	if spec.OldCacheSetManifestSHA256 == "" || spec.NewCacheSetManifestSHA256 == "" {
		t.Fatalf("both manifest hashes must be recorded: %+v", spec)
	}
	if spec.OldCacheSetManifestSHA256 == spec.NewCacheSetManifestSHA256 {
		t.Fatal("distinct cache sets must not share a manifest hash")
	}
	if spec.OldCacheSetFiles != 3 {
		t.Fatalf("main cache + 2 subcaches expected, unrelated siblings excluded; got %d", spec.OldCacheSetFiles)
	}
	if spec.OldCacheSetBytes != 112 {
		t.Fatalf("cache-set byte total must cover main+subcaches only; got %d", spec.OldCacheSetBytes)
	}
	if spec.OldCache != oldCache || spec.NewCache != newCache {
		t.Fatalf("resolved cache paths must be recorded: %+v", spec)
	}
}

// Must-still-fail: an unresolved or absent cache must NEVER be reported as
// provenance-complete, and must never be given a fabricated hash.
func TestWithCacheSetProvenanceRefusesUnresolvedCache(t *testing.T) {
	tmp := t.TempDir()
	present := writeCacheSet(t, tmp, "dyld_shared_cache_arm64e", map[string]int{"dyld_shared_cache_arm64e": 16})
	for name, in := range map[string]variantdiff.Input{
		"missing-old":  {OldDyldCachePath: filepath.Join(tmp, "nope"), NewDyldCachePath: present},
		"empty-new":    {OldDyldCachePath: present, NewDyldCachePath: "  "},
		"both-absent":  {},
		"dir-not-file": {OldDyldCachePath: tmp, NewDyldCachePath: present},
	} {
		spec := withCacheSetProvenance(diffCacheSidecar{}, in)
		if spec.CacheProvenanceComplete {
			t.Fatalf("%s: unresolved cache must not read as provenance-complete: %+v", name, spec)
		}
	}
}

func TestVariantMissFixDerivesFeedbackProvenanceWhenOmitted(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_ROOT", root)
	learning.SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	captureStdout(t, func() {
		cmdVariantMissFix([]string{
			"-lead", "ipswxd-provenance-gap",
			"-class", "coverage-gap",
			"-details", "classification came from current review lane",
			"-symbol", "WebKit::StorageManager::example",
		})
	})

	rows := learning.FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("variant-miss-fix feedback rows=%d, want action+observation: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.Provenance == "" {
			t.Fatalf("%s feedback row has blank provenance: %+v", row.Kind, row)
		}
		for _, want := range []string{"source_rev=", "target_build=", "input_sha256="} {
			if !strings.Contains(row.Provenance, want) {
				t.Fatalf("%s provenance %q missing %s", row.Kind, row.Provenance, want)
			}
		}
		if strings.Contains(strings.ToLower(row.Provenance), "placeholder") {
			t.Fatalf("%s provenance contains placeholder: %q", row.Kind, row.Provenance)
		}
	}
}

// A pre-provenance sidecar with the same spec hash is stale: it cannot identify
// the cache set that produced the leads and must force recomputation.
func TestDiffCacheCurrentRejectsLegacyAndMismatchedProvenance(t *testing.T) {
	tmp := t.TempDir()
	oldCache := writeCacheSet(t, filepath.Join(tmp, "old"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 32,
	})
	newCache := writeCacheSet(t, filepath.Join(tmp, "new"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 64,
	})
	current := withCacheSetProvenance(diffCacheSidecar{SpecHash: "same"}, variantdiff.Input{
		OldDyldCachePath: oldCache,
		NewDyldCachePath: newCache,
	})
	good := current
	good.CompletionStatus = "complete"
	if !diffCacheCurrent(good, current) {
		t.Fatalf("matching provenance-complete sidecar must be current: %+v", good)
	}
	legacy := diffCacheSidecar{SpecHash: "same"}
	if diffCacheCurrent(legacy, current) {
		t.Fatal("legacy sidecar without cache_provenance_complete must not be current")
	}
	mismatched := good
	mismatched.NewCacheSetManifestSHA256 = "different"
	if diffCacheCurrent(mismatched, current) {
		t.Fatal("sidecar with mismatched cache-set manifest must not be current")
	}
}

// IPSW/build-driven runs resolve caches inside variantdiff. The CLI sidecar must
// be built from those resolved paths, otherwise a successful run writes
// cache_provenance_complete=false and stale evidence can pass as fresh.
func TestResolveDyldCachePathsPinsStagedCachesBeforeSidecar(t *testing.T) {
	tmp := t.TempDir()
	oldCache := writeCacheSet(t, filepath.Join(tmp, "old", "25D2140__MacOS"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 32,
	})
	newCache := writeCacheSet(t, filepath.Join(tmp, "new", "25E246__MacOS"), "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 64,
	})
	writeCacheSetProvenance(t, oldCache, "25D2140")
	writeCacheSetProvenance(t, newCache, "25E246")
	resolved, err := variantdiff.ResolveDyldCachePaths(context.Background(), variantdiff.Input{
		OldBuild:     "25D2140",
		NewBuild:     "25E246",
		WorkDir:      tmp,
		IPSWToolPath: "/bin/echo",
		DyldArch:     "arm64e",
	}, tmp)
	if err != nil {
		t.Fatal(err)
	}
	spec := withCacheSetProvenance(diffCacheSidecar{}, resolved)
	if !spec.CacheProvenanceComplete {
		t.Fatalf("resolved staged caches must produce complete provenance: %+v", spec)
	}
	if spec.OldCache != oldCache || spec.NewCache != newCache {
		t.Fatalf("resolved cache paths not pinned: old=%q new=%q", spec.OldCache, spec.NewCache)
	}
}

// The manifest hash must react to a truncated/re-extracted subcache, otherwise a
// stale artifact keeps the identity of a cache set that no longer exists.
func TestCacheSetManifestHashChangesWithSubcacheDelta(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "set")
	cache := writeCacheSet(t, dir, "dyld_shared_cache_arm64e", map[string]int{
		"dyld_shared_cache_arm64e":    16,
		"dyld_shared_cache_arm64e.01": 32,
	})
	base, _, _ := variantdiff.CacheSetManifestHash(cache)
	if again, _, _ := variantdiff.CacheSetManifestHash(cache); again != base {
		t.Fatal("manifest hash must be stable across calls on an unchanged cache set")
	}
	if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_arm64e.01"), make([]byte, 33), 0o644); err != nil {
		t.Fatal(err)
	}
	if truncated, _, _ := variantdiff.CacheSetManifestHash(cache); truncated == base {
		t.Fatal("a resized subcache must change the cache-set manifest hash")
	}
	if err := os.Remove(filepath.Join(dir, "dyld_shared_cache_arm64e.01")); err != nil {
		t.Fatal(err)
	}
	if dropped, files, _ := variantdiff.CacheSetManifestHash(cache); dropped == base || files != 1 {
		t.Fatalf("a dropped subcache must change the manifest hash and the file count; files=%d", files)
	}
}

// The typed record is the hunter's oracle answer. It must be machine-readable and
// must state that nothing was cached, so the row cannot be advanced.
func TestEmitDiffDeadlineExceededRecordIsTypedAndRefusesCache(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = out
	emitDiffDeadlineExceeded("/w/leads/pair.json", variantdiff.Input{
		OldBuild:     "25D2140",
		NewBuild:     "25E246",
		TargetImages: []string{"/System/Library/Frameworks/CoreSpotlight.framework/CoreSpotlight"},
	}, 30*time.Minute, 30*time.Minute)
	os.Stdout = saved
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("deadline record must be structured JSON, got %q: %v", raw, err)
	}
	if rec["deadline_exceeded"] != true {
		t.Fatalf("deadline_exceeded must be a structured true, got %v", rec["deadline_exceeded"])
	}
	if rec["completion_status"] != "deadline-exceeded" {
		t.Fatalf("completion_status must be typed, got %v", rec["completion_status"])
	}
	if rec["old_build"] != "25D2140" || rec["new_build"] != "25E246" {
		t.Fatalf("record must name the exact build pair: %v", rec)
	}
	if !strings.Contains(rec["note"].(string), "must not be marked diffed") {
		t.Fatalf("record must state the row cannot be advanced: %v", rec["note"])
	}
	if _, err := os.Stat("/w/leads/pair.json"); err == nil {
		t.Fatal("deadline path must not write a leads cache")
	}
}
