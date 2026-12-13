package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFullInstallerSelectPrioritizesTypedDemand(t *testing.T) {
	rows := []fullInstallerManifestRow{
		{Version: "27.0", Build: "26A428", SourceType: "ipsw"},
		{Version: "26.7", Build: "25G229", SourceType: "full-installer", InstallAssistantVersion: "26.7"},
		{Version: "15.8", Build: "24H23", SourceType: "installassistant", InstallAssistantVersion: "15.8"},
	}
	demand := map[string]fullInstallerStageDemand{
		"25G229": {rows: 4, maxPriority: 118},
		"24H23":  {rows: 350, maxPriority: 135},
	}
	got := selectFullInstallerRows(rows, demand, false, 1, nil)
	if len(got) != 1 || got[0].Build != "24H23" {
		t.Fatalf("selected %+v, want highest-priority full-installer demand 24H23", got)
	}
}

func TestFullInstallerMaterializesDyldWithProvenance(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work", "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
	root := filepath.Join(tmp, "installer-root")
	cacheDir := filepath.Join(root, "System", "Library", "dyld")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "dyld_shared_cache_arm64e"), []byte("cache-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := fullInstallerStageOptions{workDir: work, kernelDir: filepath.Join(tmp, "work", "variant-kernel")}
	need := fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}}
	got, err := materializeFullInstallerFromRoot(opts, root, "25G229", need)
	if err != nil {
		t.Fatalf("materializeFullInstallerFromRoot: %v", err)
	}
	if !got.dyld {
		t.Fatalf("dyld not reported staged: %+v", got)
	}
	if !appleCVEMacOSDyldInputReady("25G229") {
		t.Fatalf("staged full-installer dyld cache is not admitted by appleCVEMacOSDyldInputReady")
	}
	sidecar := filepath.Join(work, "new", "25G229__MacOS", "dyld_shared_cache_arm64e.appleworm-provenance.json")
	raw, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatalf("missing provenance sidecar: %v", err)
	}
	var doc map[string]string
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("bad sidecar JSON: %v", err)
	}
	if doc["build"] != "25G229" || doc["source"] == "" {
		t.Fatalf("bad sidecar: %+v", doc)
	}
}

func TestFullInstallerMaterializesOTAArchiveDyldAndKernel(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work", "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
	root := filepath.Join(tmp, "installer-root")
	assetDir := filepath.Join(root, "com_apple_MobileAsset_MacSoftwareUpdate")
	if err := os.MkdirAll(assetDir, 0o750); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(assetDir, "asset.zip")
	if err := os.WriteFile(archive, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldExtract := runFullInstallerIPSWOTAExtract
	runFullInstallerIPSWOTAExtract = func(args []string, timeout time.Duration) error {
		out := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--output" {
				out = args[i+1]
				break
			}
		}
		if out == "" {
			t.Fatalf("missing --output in %+v", args)
		}
		has := func(flag string) bool {
			for _, arg := range args {
				if arg == flag {
					return true
				}
			}
			return false
		}
		if has("--dyld") {
			dyldDir := filepath.Join(out, "25G229__MacOS", "System", "Library", "dyld")
			if err := os.MkdirAll(dyldDir, 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dyldDir, "dyld_shared_cache_arm64e"), []byte("cache-bytes"), 0o644); err != nil {
				return err
			}
		}
		if has("--kernel") {
			kernelDir := filepath.Join(out, "25G229__MacOS")
			if err := os.MkdirAll(kernelDir, 0o750); err != nil {
				return err
			}
			header := []byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}
			if err := os.WriteFile(filepath.Join(kernelDir, "kernelcache.release.fixture"), header, 0o644); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { runFullInstallerIPSWOTAExtract = oldExtract })

	opts := fullInstallerStageOptions{
		workDir:   work,
		kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
		timeout:   time.Second,
	}
	need := fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true, "kernelcache": true}}
	got, err := materializeFullInstallerFromRoot(opts, root, "25G229", need)
	if err != nil {
		t.Fatalf("materializeFullInstallerFromRoot: %v", err)
	}
	if !got.dyld || !got.kernel {
		t.Fatalf("OTA archive inputs not reported staged: %+v", got)
	}
	if !appleCVEMacOSDyldInputReady("25G229") {
		t.Fatal("OTA dyld cache was not admitted")
	}
	if !appleCVEVariantKernelBuildReady("25G229") {
		t.Fatal("OTA kernelcache was not admitted")
	}
}

func TestFullInstallerMaterializeCleansAutoDiscoveredInstallerApp(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(tmp, "Applications"))
	work := filepath.Join(tmp, "work", "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
	app := filepath.Join(tmp, "Applications", "Install macOS Sequoia.app")
	cacheDir := filepath.Join(app, "Contents", "SharedSupport", "System", "Library", "dyld")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "dyld_shared_cache_arm64e"), []byte("cache-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFakeInstallerApp(t, app, "15.8", "24H23", true)

	opts := fullInstallerStageOptions{
		workDir:   work,
		kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
		fetch:     false,
	}
	got, err := materializeFullInstallerBuild(opts, "15.8", "24H23", fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}})
	if err != nil {
		t.Fatal(err)
	}
	if !got.dyld {
		t.Fatal("dyld cache was not materialized")
	}
	if _, err := os.Stat(app); !os.IsNotExist(err) {
		t.Fatalf("auto-discovered installer app should be removed after successful stage, stat err=%v", err)
	}
	if !appleCVEMacOSDyldInputReady("24H23") {
		t.Fatal("staged dyld cache missing after installer cleanup")
	}
}

func TestFullInstallerStageWritesTypedDiskFloorMarker(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.MkdirAll(filepath.Join(tmp, "data", "intel"), 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "data", "intel", "macos_variant_targets.json")
	raw := []byte(`[{"version":"26.7","build":"25G229","source_type":"full-installer","installassistant_version":"26.7"}]`)
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	err = runVariantFullInstallerStage(fullInstallerStageOptions{
		platform:  "macos",
		manifest:  manifest,
		workDir:   filepath.Join(tmp, "work", "variant-diff"),
		kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
		all:       true,
		fetch:     false,
		limit:     1,
		minFreeGB: 80,
		freeGB:    12,
	})
	if err == nil {
		t.Fatalf("expected disk-floor block to return nonzero")
	}
	marker := filepath.Join(tmp, "work", "variant-full-installer-stage-blocked-macos.json")
	raw, err = os.ReadFile(marker)
	if err != nil {
		t.Fatalf("missing typed marker: %v", err)
	}
	var doc struct {
		Lane          string                      `json:"lane"`
		Platform      string                      `json:"platform"`
		BlockedCount  int                         `json:"blocked_count"`
		DeficitGB     int                         `json:"deficit_gb"`
		BlockedBuilds []fullInstallerBlockedBuild `json:"blocked_builds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("bad marker JSON: %v", err)
	}
	if doc.Lane != "variant-full-installer-stage" || doc.Platform != "macos" || doc.BlockedCount != 1 || doc.DeficitGB != 68 {
		t.Fatalf("bad marker: %+v", doc)
	}
	if len(doc.BlockedBuilds) != 1 || doc.BlockedBuilds[0].Build != "25G229" || doc.BlockedBuilds[0].Reason != "disk-floor" {
		t.Fatalf("bad blocked builds: %+v", doc.BlockedBuilds)
	}
}

func TestFullInstallerLimitDoesNotLetBlockedRowStarveNextCandidate(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.MkdirAll(filepath.Join(tmp, "data", "intel"), 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "data", "intel", "macos_variant_targets.json")
	raw := []byte(`[
		{"version":"","build":"00BAD","source_type":"full-installer","installassistant_version":""},
		{"version":"26.7","build":"25G229","source_type":"full-installer","installassistant_version":"26.7"},
		{"version":"15.7.9","build":"24G830","source_type":"full-installer","installassistant_version":"15.7.9"}
	]`)
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		err = runVariantFullInstallerStage(fullInstallerStageOptions{
			platform:  "macos",
			manifest:  manifest,
			workDir:   filepath.Join(tmp, "work", "variant-diff"),
			kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
			all:       true,
			fetch:     false,
			dryRun:    true,
			limit:     1,
			minFreeGB: 50,
			freeGB:    100,
		})
	})
	if err == nil {
		t.Fatalf("expected blocked first row to return nonzero")
	}
	// Equal priority orders by manifest position (newest first), so the first materializable row is 25G229.
	if !strings.Contains(out, "would materialize macOS 26.7 (25G229)") {
		t.Fatalf("next candidate starved after blocked first row; output=%s", out)
	}
	if strings.Contains(out, "24G830") {
		t.Fatalf("limit=1 should stop after one materializable candidate; output=%s", out)
	}
}

func TestFullInstallerSourceBlockerSkipsToNextCandidate(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.MkdirAll(filepath.Join(tmp, "data", "intel"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "work"), 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "data", "intel", "macos_variant_targets.json")
	raw := []byte(`[
{"version":"15.8","build":"24H23","source_type":"full-installer","installassistant_version":"15.8"},
{"version":"14.8.8","build":"23J620","source_type":"full-installer","installassistant_version":"14.8.8"}
]`)
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	marker := map[string]any{
		"generated_unix": time.Now().Unix(),
		"blocked_builds": []fullInstallerBlockedBuild{{Version: "15.8", Build: "24H23", Reason: "softwareupdate-fetch", Phase: "materialize"}},
	}
	markerRaw, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fullInstallerBlockedMarkerPath(), markerRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		if err := runVariantFullInstallerStage(fullInstallerStageOptions{
			platform:  "macos",
			manifest:  manifest,
			workDir:   filepath.Join(tmp, "work", "variant-diff"),
			kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
			all:       true,
			fetch:     false,
			dryRun:    true,
			limit:     1,
			minFreeGB: 50,
			freeGB:    100,
		}); err == nil {
			t.Fatalf("a carried source blocker must still make the pass exit nonzero")
		}
	})
	if !strings.Contains(out, "BLOCKED_FULL_INSTALLER: 15.8/24H23 reason=softwareupdate-fetch") {
		t.Fatalf("fresh source blocker must still be reported; output=%s", out)
	}
	if strings.Contains(out, "would materialize macOS 15.8 (24H23)") {
		t.Fatalf("fresh source blocker should not be retried; output=%s", out)
	}
	if !strings.Contains(out, "would materialize macOS 14.8.8 (23J620)") {
		t.Fatalf("fresh source blocker did not advance to next candidate; output=%s", out)
	}
}

func TestFullInstallerSourceBlockerPerBuildExpiry(t *testing.T) {
	tmp := t.TempDir()
	oldCwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldCwd) })
	if err := os.MkdirAll("work", 0o750); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	expiredUnix := now - int64(fullInstallerBlockedMarkerTTL/time.Second) - 60
	freshUnix := now - 60
	marker := fmt.Sprintf(`{"generated_unix":%d,"blocked_builds":[{"build":"expired","reason":"softwareupdate-fetch","observed_unix":%d},{"build":"fresh","reason":"softwareupdate-fetch","observed_unix":%d}]}`, now, expiredUnix, freshUnix)
	if err := os.WriteFile(fullInstallerBlockedMarkerPath(), []byte(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadFullInstallerSourceBlockedBuilds()
	if _, ok := got["expired"]; ok {
		t.Fatal("rewritten marker header extended an expired build blocker")
	}
	if _, ok := got["fresh"]; !ok {
		t.Fatal("fresh sibling blocker must remain parked")
	}
	if err := writeFullInstallerBlockedMarker(fullInstallerStageOptions{freeGB: 100}, []fullInstallerBlockedBuild{got["fresh"]}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fullInstallerBlockedMarkerPath())
	if err != nil {
		t.Fatal(err)
	}
	var rewritten struct {
		BlockedBuilds []struct {
			ObservedUnix int64 `json:"observed_unix"`
		} `json:"blocked_builds"`
	}
	if err := json.Unmarshal(raw, &rewritten); err != nil {
		t.Fatal(err)
	}
	if len(rewritten.BlockedBuilds) != 1 || rewritten.BlockedBuilds[0].ObservedUnix != freshUnix {
		t.Fatalf("carried blocker age changed on rewrite: %+v", rewritten.BlockedBuilds)
	}
}

func TestFullInstallerLegacySourceBlockerKeepsOriginalAge(t *testing.T) {
	tmp := t.TempDir()
	oldCwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldCwd) })
	if err := os.MkdirAll("work", 0o750); err != nil {
		t.Fatal(err)
	}
	createdUnix := time.Now().Unix() - 60
	marker := fmt.Sprintf(`{"generated_unix":%d,"blocked_builds":[{"build":"legacy","reason":"catalog-miss"}]}`, createdUnix)
	if err := os.WriteFile(fullInstallerBlockedMarkerPath(), []byte(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadFullInstallerSourceBlockedBuilds()
	encoded, err := json.Marshal(got["legacy"])
	if err != nil {
		t.Fatal(err)
	}
	var carried struct {
		ObservedUnix int64 `json:"observed_unix"`
	}
	if err := json.Unmarshal(encoded, &carried); err != nil {
		t.Fatal(err)
	}
	if carried.ObservedUnix != createdUnix {
		t.Fatalf("legacy blocker lost original age: %s", encoded)
	}
}

func TestFullInstallerLimitedRunPreservesUnvisitedSourceBlocker(t *testing.T) {
	tmp := t.TempDir()
	oldCwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldCwd) })
	if err := os.MkdirAll("work", 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "macos_variant_targets.json")
	if err := os.WriteFile(manifest, []byte(`[
{"version":"13.0","build":"22A111","source_type":"full-installer","installassistant_version":"13.0"},
{"version":"14.8.8","build":"23J620","source_type":"full-installer","installassistant_version":"14.8.8"}
]`), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := fmt.Sprintf(`{"generated_unix":%d,"blocked_builds":[{"build":"23J620","reason":"softwareupdate-fetch"}]}`, time.Now().Unix())
	if err := os.WriteFile(fullInstallerBlockedMarkerPath(), []byte(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = runVariantFullInstallerStage(fullInstallerStageOptions{
		platform: "macos", manifest: manifest, all: true, fetch: false, limit: 1,
		installerRoot: filepath.Join(tmp, "missing-installer-root"),
		workDir:       filepath.Join(tmp, "variant-diff"), kernelDir: filepath.Join(tmp, "variant-kernel"),
		minFreeGB: 1, freeGB: 100,
	})
	got := loadFullInstallerSourceBlockedBuilds()
	if _, ok := got["23J620"]; !ok {
		t.Fatal("limited run dropped an unvisited fresh source blocker")
	}
}

func TestFullInstallerCatalogMissDoesNotConsumeMaterializeLimit(t *testing.T) {
	// Exercise the per-candidate limit accounting independent of the local-source ordering preference.
	oldOrdering := fullInstallerOrderingSource
	fullInstallerOrderingSource = func(fullInstallerStageOptions, string, string) (fullInstallerFetchSource, int64) { return "", 0 }
	t.Cleanup(func() { fullInstallerOrderingSource = oldOrdering })
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(home, "Applications"))
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")
	if err := os.MkdirAll(filepath.Join(tmp, "data", "intel"), 0o750); err != nil {
		t.Fatal(err)
	}
	catalog := filepath.Join(tmp, "catalog.json")
	if err := os.WriteFile(catalog, []byte(`{"Products":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", catalog)
	manifest := filepath.Join(tmp, "data", "intel", "macos_variant_targets.json")
	raw := []byte(`[
{"version":"14.0","build":"14A000","source_type":"full-installer","installassistant_version":"14.0"},
{"version":"15.7.9","build":"24G830","source_type":"full-installer","installassistant_version":"15.7.9"}
]`)
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(home, "Applications", "Install macOS Sequoia.app")
	writeFakeInstallerApp(t, app, "15.7.9", "24G830", true)
	dyldDir := filepath.Join(app, "Contents", "SharedSupport", "System", "Library", "dyld")
	if err := os.MkdirAll(dyldDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dyldDir, "dyld_shared_cache_arm64e"), []byte("cache-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	kernelDir := filepath.Join(app, "Contents", "SharedSupport", "System", "Library", "KernelCollections")
	if err := os.MkdirAll(kernelDir, 0o750); err != nil {
		t.Fatal(err)
	}
	kernelHeader := []byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}
	if err := os.WriteFile(filepath.Join(kernelDir, "BootKernelExtensions.kc"), kernelHeader, 0o644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		err = runVariantFullInstallerStage(fullInstallerStageOptions{
			platform:  "macos",
			manifest:  manifest,
			workDir:   filepath.Join(tmp, "work", "variant-diff"),
			kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
			cacheDir:  filepath.Join(tmp, "work", "full-installers"),
			all:       true,
			fetch:     true,
			limit:     1,
			minFreeGB: 1,
			freeGB:    100,
		})
	})
	if err == nil {
		t.Fatalf("expected catalog miss to keep blocked marker nonzero")
	}
	if !strings.Contains(out, "BLOCKED_FULL_INSTALLER: 14.0/14A000 reason=catalog-miss") {
		t.Fatalf("expected first build catalog miss, output=%s", out)
	}
	if !strings.Contains(out, "STAGED_FULL_INSTALLER: 24G830") {
		t.Fatalf("catalog miss consumed materialization limit before lower candidate, output=%s", out)
	}
}

func TestFullInstallerDryRunSummaryMissingBuild(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	marker := fullInstallerBlockedMarkerPath()
	if err := os.MkdirAll(filepath.Dir(marker), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("prior live blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "targets.json")
	if err := os.WriteFile(manifest, []byte(`[{"version":"14.0","build":"14A999","source_type":"full-installer"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() {
		runErr = runVariantFullInstallerStage(fullInstallerStageOptions{
			platform: "macos", manifest: manifest, workDir: filepath.Join(tmp, "diff"),
			kernelDir: filepath.Join(tmp, "kernel"), cacheDir: filepath.Join(tmp, "cache"),
			all: true, dryRun: true, freeGB: 100, minFreeGB: 1,
		})
	})
	if runErr != nil {
		t.Fatal(runErr)
	}
	if !strings.Contains(out, "PLANNED_FULL_INSTALLER: 14A999") || !strings.Contains(out, "skipped=0 planned=1") || strings.Contains(out, "OK_FULL_INSTALLER: 14A999") {
		t.Fatalf("missing build must remain planned, not ready: %s", out)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "prior live blocker" {
		t.Fatalf("dry run must preserve live blocker marker: %q, %v", raw, err)
	}
}

func TestFullInstallerDryRunSummaryReadyBuild(t *testing.T) {
	out := captureStdout(t, func() {
		if err := emitFullInstallerStageSummary(fullInstallerStageOptions{dryRun: true}, nil, []string{"24G830"}, nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "OK_FULL_INSTALLER: 24G830 already materialized") || !strings.Contains(out, "skipped=1 planned=0") || strings.Contains(out, "PLANNED_FULL_INSTALLER: 24G830") {
		t.Fatalf("ready build must remain skipped, not planned: %s", out)
	}
}

func TestFullInstallerSourceBlockedNotReady(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.MkdirAll("work", 0o750); err != nil {
		t.Fatal(err)
	}
	marker := `{"generated_unix":` + fmt.Sprint(time.Now().Unix()) + `,"blocked_builds":[{"version":"14.0","build":"14A999","reason":"catalog-miss","phase":"materialize"}]}`
	if err := os.WriteFile(fullInstallerBlockedMarkerPath(), []byte(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "targets.json")
	if err := os.WriteFile(manifest, []byte(`[{"version":"14.0","build":"14A999","source_type":"full-installer"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() {
		runErr = runVariantFullInstallerStage(fullInstallerStageOptions{platform: "macos", manifest: manifest, workDir: filepath.Join(tmp, "diff"), kernelDir: filepath.Join(tmp, "kernel"), cacheDir: filepath.Join(tmp, "cache"), all: true, dryRun: true, freeGB: 100, minFreeGB: 1})
	})
	if runErr == nil {
		t.Fatal("expected blocked stage result")
	}
	if !strings.Contains(out, "BLOCKED_FULL_INSTALLER: 14.0/14A999") || !strings.Contains(out, "skipped=0") || strings.Contains(out, "OK_FULL_INSTALLER: 14A999") {
		t.Fatalf("source-blocked build falsely classified ready: %s", out)
	}
}

func TestFullInstallerLimitCapsNoFetchMaterializationBlockers(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.MkdirAll(filepath.Join(tmp, "data", "intel"), 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(tmp, "data", "intel", "macos_variant_targets.json")
	raw := []byte(`[
		{"version":"26.7","build":"25G229","source_type":"full-installer","installassistant_version":"26.7"},
		{"version":"15.7.9","build":"24G830","source_type":"full-installer","installassistant_version":"15.7.9"}
	]`)
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	err = runVariantFullInstallerStage(fullInstallerStageOptions{
		platform:      "macos",
		manifest:      manifest,
		workDir:       filepath.Join(tmp, "work", "variant-diff"),
		kernelDir:     filepath.Join(tmp, "work", "variant-kernel"),
		cacheDir:      filepath.Join(tmp, "work", "full-installers"),
		installerRoot: filepath.Join(tmp, "missing-installer-root"),
		all:           true,
		fetch:         false,
		limit:         1,
		minFreeGB:     1,
		freeGB:        100,
	})
	if err == nil {
		t.Fatalf("expected no-fetch materialization blocker")
	}
	marker := filepath.Join(tmp, "work", "variant-full-installer-stage-blocked-macos.json")
	raw, err = os.ReadFile(marker)
	if err != nil {
		t.Fatalf("missing typed marker: %v", err)
	}
	var doc struct {
		BlockedBuilds []fullInstallerBlockedBuild `json:"blocked_builds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("bad marker JSON: %v", err)
	}
	if len(doc.BlockedBuilds) != 1 {
		t.Fatalf("limit=1 wrote %d blockers: %+v", len(doc.BlockedBuilds), doc.BlockedBuilds)
	}
}

func TestFullInstallerDefaultFloorTracksMacOSStageFloor(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_STAGE_MIN_FREE_GB", "")
	t.Setenv("APPLEWORM_MACOS_STAGE_MIN_FREE_GB", "")
	if got := fullInstallerDefaultMinFreeGB(); got != 50 {
		t.Fatalf("default floor=%d, want macOS staging default 50", got)
	}

	t.Setenv("APPLEWORM_MACOS_STAGE_MIN_FREE_GB", "64")
	if got := fullInstallerDefaultMinFreeGB(); got != 64 {
		t.Fatalf("macOS floor=%d, want 64", got)
	}

	t.Setenv("APPLEWORM_FULL_INSTALLER_STAGE_MIN_FREE_GB", "90")
	if got := fullInstallerDefaultMinFreeGB(); got != 90 {
		t.Fatalf("full-installer override=%d, want 90", got)
	}
}

func TestFullInstallerCatalogPackageResolutionUsesDistributionIdentity(t *testing.T) {
	catalog := []byte(`{
		"Products": {
			"142-00000": {
				"ExtendedMetaInfo": {"InstallAssistantPackageIdentifiers": {"SharedSupport": "com.apple.pkg.InstallAssistant.macOSSequoia"}},
				"Distributions": {"English": "https://example.invalid/142-00000.English.dist"},
				"Packages": [
					{"URL": "https://example.invalid/InstallInfo.plist", "Size": 181},
					{"URL": "https://example.invalid/InstallAssistant.pkg", "Size": 15664077639, "Digest": "abc123"}
				]
			},
			"142-ignored": {
				"Distributions": {"English": "https://example.invalid/ignored.dist"},
				"Packages": [{"URL": "https://example.invalid/InstallAssistant.pkg", "Size": 1}]
			}
		}
	}`)
	got, err := resolveFullInstallerCatalogPackage(catalog, "15.8", "24H23", "", func(rawURL string) ([]byte, error) {
		switch rawURL {
		case "https://example.invalid/142-00000.English.dist":
			return []byte(`<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`), nil
		case "https://example.invalid/ignored.dist":
			return []byte(`<auxinfo> BUILD 25G229 VERSION 26.7 SUBUNDLE:com.apple.InstallAssistant.macOSTahoe CUSTOMER</auxinfo>`), nil
		default:
			t.Fatalf("unexpected distribution URL %s", rawURL)
			return nil, nil
		}
	})
	if err != nil {
		t.Fatalf("resolveFullInstallerCatalogPackage: %v", err)
	}
	if got.ProductID != "142-00000" || got.Version != "15.8" || got.Build != "24H23" || got.Size != 15664077639 {
		t.Fatalf("bad package resolution: %+v", got)
	}
	if got.URL != "https://example.invalid/InstallAssistant.pkg" {
		t.Fatalf("URL=%q", got.URL)
	}
}

func TestFullInstallerProductMetadataHintPrioritizesExactProduct(t *testing.T) {
	tmp := t.TempDir()
	metadata := filepath.Join(tmp, "ProductMetadata.json")
	raw := []byte(`[
		{"cachedProductKey":"142-ignored","auxinfo":{"BUILD":"25G229","VERSION":"26.7"},"tags":["SUBUNDLE:com.apple.InstallAssistant.macOSTahoe","CUSTOMER"]},
		{"cachedProductKey":"142-16660","auxinfo":{"BUILD":"24H23","VERSION":"15.8"},"tags":["SUBUNDLE:com.apple.InstallAssistant.macOSSequoia","CUSTOMER"]}
	]`)
	if err := os.WriteFile(metadata, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_PRODUCT_METADATA", metadata)
	got, err := fullInstallerProductIDFromMetadata("15.8", "24H23")
	if err != nil {
		t.Fatalf("fullInstallerProductIDFromMetadata: %v", err)
	}
	if got != "142-16660" {
		t.Fatalf("product hint=%q, want 142-16660", got)
	}

	catalog := []byte(`{
		"Products": {
			"142-00000": {
				"ExtendedMetaInfo": {"InstallAssistantPackageIdentifiers": {"SharedSupport": "com.apple.pkg.InstallAssistant.macOSSequoia"}},
				"Distributions": {"English": "https://example.invalid/slow.dist"},
				"Packages": [{"URL": "https://example.invalid/InstallAssistant.pkg", "Size": 1}]
			},
			"142-16660": {
				"ExtendedMetaInfo": {"InstallAssistantPackageIdentifiers": {"SharedSupport": "com.apple.pkg.InstallAssistant.macOSSequoia"}},
				"Distributions": {"English": "https://example.invalid/142-16660.English.dist"},
				"Packages": [{"URL": "https://example.invalid/InstallAssistant.pkg", "Size": 2}]
			}
		}
	}`)
	calls := 0
	pkg, err := resolveFullInstallerCatalogPackage(catalog, "15.8", "24H23", got, func(rawURL string) ([]byte, error) {
		calls++
		if rawURL != "https://example.invalid/142-16660.English.dist" {
			t.Fatalf("metadata hint did not prioritize exact product; fetched %s", rawURL)
		}
		return []byte(`<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`), nil
	})
	if err != nil {
		t.Fatalf("resolveFullInstallerCatalogPackage: %v", err)
	}
	if calls != 1 || pkg.ProductID != "142-16660" || pkg.Size != 2 {
		t.Fatalf("bad hinted resolution calls=%d pkg=%+v", calls, pkg)
	}
}

func TestFullInstallerCatalogPlistFallbackSanitizesNonJSONValues(t *testing.T) {
	t.Setenv("APPLEWORM_PYTHON", "python3")
	catalog := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>IndexDate</key><date>2026-10-07T00:00:00Z</date>
  <key>Products</key>
  <dict>
    <key>142-16660</key>
    <dict>
      <key>OpaqueDigest</key><data>AQID</data>
      <key>ExtendedMetaInfo</key>
      <dict>
        <key>InstallAssistantPackageIdentifiers</key>
        <dict><key>SharedSupport</key><string>com.apple.pkg.InstallAssistant.macOSSequoia</string></dict>
      </dict>
      <key>Distributions</key>
      <dict><key>English</key><string>https://example.invalid/142-16660.English.dist</string></dict>
      <key>Packages</key>
      <array>
        <dict>
          <key>URL</key><string>https://example.invalid/InstallAssistant.pkg</string>
          <key>Size</key><integer>2</integer>
        </dict>
      </array>
    </dict>
  </dict>
</dict>
</plist>`)

	catalogJSON, err := fullInstallerCatalogBytesToJSON(catalog)
	if err != nil {
		t.Fatalf("fullInstallerCatalogBytesToJSON plist fallback: %v", err)
	}
	pkg, err := resolveFullInstallerCatalogPackage(catalogJSON, "15.8", "24H23", "", func(rawURL string) ([]byte, error) {
		if rawURL != "https://example.invalid/142-16660.English.dist" {
			t.Fatalf("unexpected distribution URL %s", rawURL)
		}
		return []byte(`<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`), nil
	})
	if err != nil {
		t.Fatalf("resolveFullInstallerCatalogPackage: %v", err)
	}
	if pkg.ProductID != "142-16660" || pkg.Size != 2 {
		t.Fatalf("bad package from plist fallback: %+v", pkg)
	}
}

func TestFullInstallerSoftwareUpdateFallbackDefaultsForCatalogMiss(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "")
	if !fullInstallerSoftwareUpdateFallbackAllowed(errors.New("catalog has no InstallAssistant.pkg for 15.8/24H23")) {
		t.Fatalf("catalog miss should use softwareupdate fallback by default")
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")
	if fullInstallerSoftwareUpdateFallbackAllowed(errors.New("catalog has no InstallAssistant.pkg for 15.8/24H23")) {
		t.Fatalf("softwareupdate fallback disable switch did not block catalog miss")
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "")
	if fullInstallerSoftwareUpdateFallbackAllowed(errors.New("pkgutil expand failed")) {
		t.Fatalf("non-catalog errors must not fall back to softwareupdate")
	}
}

func TestFullInstallerFetchTimeoutDefaultIsFailFast(t *testing.T) {
	if fullInstallerDefaultFetchTimeoutSec > 30*60 {
		t.Fatalf("default softwareupdate fallback timeout is too high: %ds", fullInstallerDefaultFetchTimeoutSec)
	}
}

func TestFullInstallerSoftwareUpdateMismatchIsTyped(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(home, "Applications"))
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "")
	catalog := filepath.Join(tmp, "catalog.json")
	if err := os.WriteFile(catalog, []byte(`{"Products":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", catalog)
	stale := filepath.Join(home, "Applications", "Install macOS Sequoia.app")
	writeFakeInstallerApp(t, stale, "15.8", "24H22", true)

	oldFetch := fetchFullInstallerFunc
	fetchFullInstallerFunc = func(version string, timeout time.Duration) error { return nil }
	t.Cleanup(func() { fetchFullInstallerFunc = oldFetch })

	_, err = materializeFullInstallerBuild(fullInstallerStageOptions{
		workDir:   filepath.Join(tmp, "work", "variant-diff"),
		kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
		cacheDir:  filepath.Join(tmp, "work", "full-installers"),
		fetch:     true,
		timeout:   time.Second,
	}, "15.7.9", "24G830", fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}})
	if err == nil {
		t.Fatal("expected softwareupdate mismatch")
	}
	if !strings.Contains(err.Error(), "no installer app matched 15.7.9/24G830") {
		t.Fatalf("mismatch detail hidden by catalog miss: %v", err)
	}
	if got := classifyFullInstallerStageError(err); got != "softwareupdate-mismatch" {
		t.Fatalf("classified %q, want softwareupdate-mismatch; err=%v", got, err)
	}
}

func TestFullInstallerSoftwareUpdateFailureRemovesEmptyStub(t *testing.T) {
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(home, "Applications"))
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "")
	catalog := filepath.Join(tmp, "catalog.json")
	if err := os.WriteFile(catalog, []byte(`{"Products":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", catalog)
	stub := filepath.Join(home, "Applications", "Install macOS Sequoia.app")
	writeFakeInstallerApp(t, stub, "15.7", "24G818", false)

	oldFetch := fetchFullInstallerFunc
	fetchFullInstallerFunc = func(version string, timeout time.Duration) error {
		return errors.New("softwareupdate fetch failed: postinstall failed")
	}
	t.Cleanup(func() { fetchFullInstallerFunc = oldFetch })

	_, err = materializeFullInstallerBuild(fullInstallerStageOptions{
		workDir:   filepath.Join(tmp, "work", "variant-diff"),
		kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
		cacheDir:  filepath.Join(tmp, "work", "full-installers"),
		fetch:     true,
		timeout:   time.Second,
	}, "15.7.9", "24G830", fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}})
	if err == nil {
		t.Fatal("expected softwareupdate failure")
	}
	if !strings.Contains(err.Error(), "removed empty softwareupdate installer stub") {
		t.Fatalf("stub cleanup not reported: %v", err)
	}
	if _, statErr := os.Stat(stub); !os.IsNotExist(statErr) {
		t.Fatalf("empty softwareupdate stub still present, stat err=%v", statErr)
	}
}

func TestFullInstallerPackageDiskAccountsForExpansionScratch(t *testing.T) {
	opts := fullInstallerStageOptions{minFreeGB: 50, freeGB: 79}
	pkg := fullInstallerCatalogPackage{Size: 15 * 1024 * 1024 * 1024}
	err := ensureFullInstallerPackageDisk(opts, pkg)
	if err == nil {
		t.Fatalf("expected package+expand scratch disk floor block")
	}
	blocked := fullInstallerBlockedBuildFromError("15.8", "24H23", "materialize", err)
	if blocked.FreeGB != 79 || blocked.FloorGB != 80 || blocked.DeficitGB != 1 {
		t.Fatalf("typed disk floor = free %d floor %d deficit %d, want 79/80/1", blocked.FreeGB, blocked.FloorGB, blocked.DeficitGB)
	}
	tmp := t.TempDir()
	old, chdirErr := os.Getwd()
	if chdirErr != nil {
		t.Fatal(chdirErr)
	}
	if chdirErr := os.Chdir(tmp); chdirErr != nil {
		t.Fatal(chdirErr)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := writeFullInstallerBlockedMarker(opts, []fullInstallerBlockedBuild{blocked}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fullInstallerBlockedMarkerPath())
	if err != nil {
		t.Fatal(err)
	}
	var marker struct {
		FreeGB    int `json:"free_gb"`
		FloorGB   int `json:"floor_gb"`
		DeficitGB int `json:"deficit_gb"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		t.Fatal(err)
	}
	if marker.FreeGB != 79 || marker.FloorGB != 80 || marker.DeficitGB != 1 {
		t.Fatalf("marker disk floor = free %d floor %d deficit %d, want 79/80/1", marker.FreeGB, marker.FloorGB, marker.DeficitGB)
	}
	opts.freeGB = 80
	if err := ensureFullInstallerPackageDisk(opts, pkg); err != nil {
		t.Fatalf("unexpected disk floor block at exact package+expand threshold: %v", err)
	}
}

func TestFullInstallerRootCandidatesFindExpandedPackageSharedSupport(t *testing.T) {
	tmp := t.TempDir()
	shared := filepath.Join(tmp, "Payload", "Applications", "Install macOS Sequoia.app", "Contents", "SharedSupport")
	if err := os.MkdirAll(shared, 0o750); err != nil {
		t.Fatal(err)
	}
	got := fullInstallerRootCandidates(tmp)
	wantApp := filepath.Dir(filepath.Dir(shared))
	seenShared := false
	seenApp := false
	for _, path := range got {
		if path == shared {
			seenShared = true
		}
		if path == wantApp {
			seenApp = true
		}
	}
	if !seenShared || !seenApp {
		t.Fatalf("expanded package roots missing app/shared support: got=%v shared=%t app=%t", got, seenShared, seenApp)
	}
}

func TestFullInstallerFetchWatchdogKillsZeroProgressWorker(t *testing.T) {
	root := t.TempDir()
	start := time.Now()
	_, err := runFullInstallerFetchWatched("/bin/sleep", []string{"30"}, 20*time.Second, 300*time.Millisecond, 50*time.Millisecond, []string{root})
	if !errors.Is(err, errFullInstallerMaterializerStalled) {
		t.Fatalf("expected materializer-stalled, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("watchdog did not stop the stalled worker promptly: %s", time.Since(start))
	}
	if got := classifyFullInstallerStageError(fmt.Errorf("softwareupdate fetch 15.8: %w", err)); got != "materializer-stalled" {
		t.Fatalf("classifier = %q, want materializer-stalled", got)
	}
	if !fullInstallerSourceBlockerReason("materializer-stalled") {
		t.Fatal("materializer-stalled must be a typed source blocker so the loader honors the marker TTL")
	}
}

func TestFullInstallerFetchWatchdogKeepsProgressingWorker(t *testing.T) {
	root := t.TempDir()
	// Output keeps growing past the stall window, so the worker must run to completion.
	out, err := runFullInstallerFetchWatched("/bin/sh", []string{"-c", "for i in 1 2 3 4 5 6 7 8; do echo Downloading $i; sleep 0.1; done"}, 20*time.Second, 300*time.Millisecond, 50*time.Millisecond, []string{root})
	if err != nil {
		t.Fatalf("progressing worker must not be killed: %v", err)
	}
	if !strings.Contains(out, "Downloading 8") {
		t.Fatalf("worker output truncated: %q", out)
	}
}

func TestFullInstallerFetchWatchdogCountsByteDeltaAsProgress(t *testing.T) {
	root := t.TempDir()
	script := "for i in 1 2 3 4 5 6 7 8; do printf x >> " + filepath.Join(root, "partial.pkg") + "; sleep 0.1; done"
	if _, err := runFullInstallerFetchWatched("/bin/sh", []string{"-c", script}, 20*time.Second, 300*time.Millisecond, 50*time.Millisecond, []string{root}); err != nil {
		t.Fatalf("byte delta without output must count as progress: %v", err)
	}
}
