package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiskPruneDryRunAndExecute(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 6, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-96 * time.Hour)
	fresh := now.Add(-1 * time.Hour)

	oldWork := filepath.Join(root, "work", "old-lead")
	newWork := filepath.Join(root, "work", "new-lead")
	oldLog := filepath.Join(root, "logs", "old.prev")
	oldCache := filepath.Join(root, "work", "variant-diff", "ipsw-cross-version-diff")
	writeDiskFixture(t, filepath.Join(oldWork, "craft.bin"), 1024, old)
	writeDiskFixture(t, filepath.Join(newWork, "tool.m"), 128, fresh)
	writeDiskFixture(t, oldLog, 512, old)
	writeDiskFixture(t, filepath.Join(oldCache, "dyld_shared_cache_arm64e"), 2048, old)
	_ = os.Chtimes(oldWork, old, old)
	_ = os.Chtimes(newWork, fresh, fresh)
	_ = os.Chtimes(oldCache, old, old)

	opts := defaultDiskOptions("prune")
	opts.Root = root
	opts.Execute = false
	opts.WorkAge = 24 * time.Hour
	opts.LogAge = 24 * time.Hour
	opts.CacheAge = 24 * time.Hour
	opts.KeepWork = 1
	opts.now = now
	report, err := pruneDisk(opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.PrunedBytes == 0 {
		t.Fatalf("dry-run should identify prunable bytes: %+v", report)
	}
	if _, err := os.Stat(oldWork); err != nil {
		t.Fatalf("dry-run removed old work dir: %v", err)
	}

	opts.Execute = true
	report, err = pruneDisk(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldWork); !os.IsNotExist(err) {
		t.Fatalf("execute should remove old work dir, stat err=%v", err)
	}
	if _, err := os.Stat(newWork); err != nil {
		t.Fatalf("execute should keep newest work dir: %v", err)
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatalf("execute should remove old .prev log, stat err=%v", err)
	}
	if _, err := os.Stat(oldCache); err != nil {
		t.Fatalf("execute should keep managed variant cache assets, stat err=%v", err)
	}
}

func TestDiskPruneKeepsManagedVariantAssetRoots(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-96 * time.Hour)
	staleWork := filepath.Join(root, "work", "old-lead")
	writeDiskFixture(t, filepath.Join(staleWork, "scratch.bin"), 1024, old)
	_ = os.Chtimes(staleWork, old, old)

	managed := []string{
		"variant-diff",
		"variant-diff-ios",
		"variant-diff-ipados",
		"variant-kernel",
		"variant-kernel-ios",
		"variant-kernel-ipados",
	}
	for _, name := range managed {
		dir := filepath.Join(root, "work", name)
		writeDiskFixture(t, filepath.Join(dir, "asset.bin"), 128, old)
		_ = os.Chtimes(dir, old, old)
	}

	opts := defaultDiskOptions("prune")
	opts.Root = root
	opts.Execute = true
	opts.WorkAge = 24 * time.Hour
	opts.CacheAge = 24 * time.Hour
	opts.KeepWork = 0
	opts.ExtraRoots = []string{filepath.Join(root, "work", "variant-kernel-ios")}
	opts.now = now
	report, err := pruneDisk(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range report.Items {
		for _, name := range managed {
			if strings.Contains(filepath.ToSlash(item.Path), "/work/"+name) {
				t.Fatalf("managed variant asset surfaced as prune candidate: %+v", item)
			}
		}
	}
	if _, err := os.Stat(staleWork); !os.IsNotExist(err) {
		t.Fatalf("execute should still remove ordinary stale work dir, stat err=%v", err)
	}
	for _, name := range managed {
		if _, err := os.Stat(filepath.Join(root, "work", name)); err != nil {
			t.Fatalf("execute should keep managed variant asset root %s: %v", name, err)
		}
	}
}

func TestDiskReportDoesNotDoubleCountCacheRootsAsWorkDirs(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 6, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-96 * time.Hour)
	cache := filepath.Join(root, "work", "dsc")
	writeDiskFixture(t, filepath.Join(cache, "dyld_shared_cache_arm64e"), 1024, old)
	_ = os.Chtimes(cache, old, old)

	opts := defaultDiskOptions("report")
	opts.Root = root
	opts.CacheAge = 24 * time.Hour
	opts.now = now
	report, err := buildDiskReport(opts)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, item := range report.Items {
		if item.Path == cache {
			kinds[item.Kind]++
		}
	}
	if kinds["cache-root"] != 1 || kinds["work-dir"] != 0 {
		t.Fatalf("cache root counted incorrectly: %+v items=%+v", kinds, report.Items)
	}
}

func TestDiskReportCommandIsReadOnly(t *testing.T) {
	root := t.TempDir()
	old := time.Now().Add(-96 * time.Hour)
	workFile := filepath.Join(root, "work", "old-lead", "craft.bin")
	writeDiskFixture(t, workFile, 256, old)
	_ = os.Chtimes(filepath.Dir(workFile), old, old)

	out := captureStdout(t, func() {
		cmdDisk([]string{"report", "-root", root})
	})
	if !strings.Contains(out, "old-lead") {
		t.Fatalf("report output missing work dir: %q", out)
	}
	if _, err := os.Stat(workFile); err != nil {
		t.Fatalf("report must be read-only: %v", err)
	}
}

func writeDiskFixture(t *testing.T, path string, size int, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}
