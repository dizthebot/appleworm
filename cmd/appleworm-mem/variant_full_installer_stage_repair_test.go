package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// variantRefreshComponentPattern reads COMPONENT_EXTRACT_PATTERN from scripts/variant-refresh.sh, the one place the
// carrier shapes are defined, so these tests never carry a second copy.
func variantRefreshComponentPattern(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "variant-refresh.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^COMPONENT_EXTRACT_PATTERN='(.*)'$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("COMPONENT_EXTRACT_PATTERN not found in scripts/variant-refresh.sh")
	}
	return string(m[1])
}

func TestFullInstallerSelectPrefersLocalSourceThenNewestAtEqualPriority(t *testing.T) {
	rows := []fullInstallerManifestRow{
		{Version: "27.2", Build: "26B123", SourceType: "full-installer"},
		{Version: "26.7.3", Build: "25G342", SourceType: "full-installer"},
		{Version: "26.7.2", Build: "25G332", SourceType: "full-installer"},
		{Version: "26.6.2", Build: "25G83", SourceType: "full-installer"},
		{Version: "15.8", Build: "24H23", SourceType: "full-installer"},
	}
	demand := map[string]fullInstallerStageDemand{
		"26B123": {rows: 275, maxPriority: 135},
		"25G342": {rows: 183, maxPriority: 135},
		"25G332": {rows: 62, maxPriority: 135},
		"25G83":  {rows: 212, maxPriority: 135},
		"24H23":  {rows: 102, maxPriority: 140},
	}
	local := func(row fullInstallerManifestRow) bool { return row.Build == "25G83" || row.Build == "25G342" }
	var got []string
	for _, row := range selectFullInstallerRows(rows, demand, false, 0, local) {
		got = append(got, row.Build)
	}
	// Higher typed priority first, then local sources in manifest (newest-first) order, then the rest newest-first.
	want := []string{"24H23", "25G342", "25G83", "26B123", "25G332"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order %v, want %v", got, want)
	}
	// No local-source knowledge falls back to manifest order, never to an arbitrary map order.
	got = nil
	for _, row := range selectFullInstallerRows(rows, demand, false, 0, nil) {
		got = append(got, row.Build)
	}
	want = []string{"24H23", "26B123", "25G342", "25G332", "25G83"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order without local %v, want %v", got, want)
	}
}

func TestFullInstallerOTAPatternFromAbsoluteMatchesRelativePayloadPaths(t *testing.T) {
	abs := variantRefreshComponentPattern(t)
	rel, err := fullInstallerOTAPatternFromAbsolute(abs)
	if err != nil {
		t.Fatal(err)
	}
	// ipsw passes the pattern to Apple's `aa extract -include-regex` (POSIX ERE): no RE2-only group syntax.
	if strings.Contains(rel, "(?") || strings.Contains(rel, `\A`) {
		t.Fatalf("rewritten pattern is not ERE-compatible: %s", rel)
	}
	if strings.Count(rel, "/") != strings.Count(abs, "/")-strings.Count(abs, "(/")-strings.Count(abs, "|/") {
		t.Fatalf("rewrite must drop exactly the slash opening each top-level alternative:\nabs=%s\nrel=%s", abs, rel)
	}
	absRE := regexp.MustCompile(abs)
	relRE := regexp.MustCompile(rel)
	for _, p := range []string{
		"/usr/sbin/cupsd",
		"/usr/libexec/gamed",
		"/usr/bin/curl",
		"/System/Library/Sandbox/Profiles/system.sb",
		"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
		"/System/Library/Filesystems/NetFSPlugins/smb.bundle/Contents/MacOS/smb",
		"/System/Library/PrivateFrameworks/X.framework/Versions/A/XPCServices/Y.xpc/Contents/MacOS/Y",
		"/usr/share/sandbox/foo.sb",
		"/usr/lib/libSystem.B.dylib",
		"/System/Library/Fonts/Apple Color Emoji.ttc",
		"/Applications/Foo.app/Contents/MacOS/Foo",
	} {
		if got, want := relRE.MatchString(strings.TrimPrefix(p, "/")), absRE.MatchString(p); got != want {
			t.Errorf("%s: relative pattern matches=%v, absolute pattern matches=%v", p, got, want)
		}
		// A leading slash is never part of an OTA payload path, so the rewritten pattern must not need one.
		if relRE.MatchString(p) && absRE.MatchString(p) {
			t.Errorf("%s: rewritten pattern still accepts the absolute spelling", p)
		}
	}
	if !relRE.MatchString("usr/sbin/cupsd") {
		t.Fatalf("rewritten pattern %q does not match usr/sbin/cupsd", rel)
	}
}

// stubOTAExtract replaces ipsw ota extract: it records the --pattern and lays the given relative files out under
// <output>/<build>__MacOS like the real tool does.
func stubOTAExtract(t *testing.T, build string, files []string, gotPattern *string, calls *int) {
	t.Helper()
	old := runFullInstallerIPSWOTAExtract
	runFullInstallerIPSWOTAExtract = func(args []string, timeout time.Duration) error {
		*calls++
		out := ""
		for i := 0; i+1 < len(args); i++ {
			switch args[i] {
			case "--output":
				out = args[i+1]
			case "--pattern":
				*gotPattern = args[i+1]
			}
		}
		for _, f := range files {
			dst := filepath.Join(out, build+"__MacOS", f)
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(dst, []byte("macho-bytes"), 0o755); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { runFullInstallerIPSWOTAExtract = old })
}

func fixtureOTAInstallerRoot(t *testing.T, tmp string) string {
	t.Helper()
	root := filepath.Join(tmp, "installer-root")
	assetDir := filepath.Join(root, "com_apple_MobileAsset_MacSoftwareUpdate")
	if err := os.MkdirAll(assetDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "asset.zip"), []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestFullInstallerComponentsRepairStagesCacheKindBuildFromOTA(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work", "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
	root := fixtureOTAInstallerRoot(t, tmp)
	var pattern string
	var calls int
	stubOTAExtract(t, "25G83", []string{"usr/sbin/cupsd", "System/Library/Sandbox/Profiles/system.sb"}, &pattern, &calls)
	// The build is already cache-backed: its components live beside the cache under a device-suffixed root.
	dir := filepath.Join(work, "new", "25G83__Mac14,5", "components")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	opts := fullInstallerStageOptions{
		workDir: work, kernelDir: filepath.Join(tmp, "kernel"), installerRoot: root, timeout: time.Second,
		freeGB: 500, minFreeGB: 1,
		repairBuild: "25G83", repairPattern: variantRefreshComponentPattern(t), repairDir: dir,
	}
	var runErr error
	out := captureStdout(t, func() { runErr = runVariantComponentsRepair(opts) })
	if runErr != nil {
		t.Fatalf("repair: %v\n%s", runErr, out)
	}
	if strings.HasPrefix(pattern, "^(/") || strings.Contains(pattern, "(/") || calls != 1 {
		t.Fatalf("ipsw pattern %q calls=%d: want one extraction with a relative pattern", pattern, calls)
	}
	for _, want := range []string{"usr/sbin/cupsd", "System/Library/Sandbox/Profiles/system.sb"} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("missing %s under components dir: %v", want, err)
		}
	}
	// Completion markers belong to the caller (variant-refresh verifies, then marks); the stager writes none.
	if markers, _ := filepath.Glob(filepath.Join(dir, ".*_extracted*")); len(markers) != 0 {
		t.Fatalf("repair must not write completion markers: %v", markers)
	}
	if !strings.Contains(out, "REPAIRED_COMPONENTS: 25G83 files=2 source=local-root") {
		t.Fatalf("summary: %s", out)
	}
	// Components-only: the repair must not stage dyld or kernelcache for the build.
	if entries, _ := filepath.Glob(filepath.Join(work, "new", "25G83__MacOS", "dyld_shared_cache*")); len(entries) != 0 {
		t.Fatalf("repair staged dyld: %v", entries)
	}
}

func TestFullInstallerComponentsRepairWithoutLocalSourceNeverFetches(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(tmp, "no-apps"))
	dir := filepath.Join(tmp, "work", "variant-diff", "new", "25G83__MacOS", "components")
	opts := fullInstallerStageOptions{
		workDir: filepath.Join(tmp, "work", "variant-diff"), cacheDir: filepath.Join(tmp, "cache"), timeout: time.Second,
		freeGB: 500, minFreeGB: 1, fetch: true, // fetch must be forced off by repair mode's caller
		repairBuild: "25G83", repairPattern: variantRefreshComponentPattern(t), repairDir: dir,
	}
	opts.fetch = false
	var runErr error
	out := captureStdout(t, func() { runErr = runVariantComponentsRepair(opts) })
	if runErr == nil || !strings.Contains(out, "BLOCKED_COMPONENT_REPAIR: 25G83 reason=installer-not-found") || !strings.Contains(out, "source=fetch") {
		t.Fatalf("want typed installer-not-found blocker naming the unresolved fetch source: err=%v out=%s", runErr, out)
	}
}

func TestFullInstallerCachedPackageIsTheOfflineSource(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(tmp, "no-apps"))
	opts := fullInstallerStageOptions{cacheDir: filepath.Join(tmp, "cache"), timeout: 30 * time.Second, freeGB: 500, minFreeGB: 1}
	if source, _ := fullInstallerLocalSource(opts, "26.6.2", "25G83"); source != "" {
		t.Fatalf("no package cached yet, got source %q", source)
	}
	_, pkgPath, _ := fullInstallerPackageStagePaths(opts, "25G83")
	if err := os.MkdirAll(filepath.Dir(pkgPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkgPath, []byte("not-a-real-pkg"), 0o644); err != nil {
		t.Fatal(err)
	}
	source, size := fullInstallerLocalSource(opts, "26.6.2", "25G83")
	if source != fullInstallerFetchSourceCachedPackage || size != int64(len("not-a-real-pkg")) {
		t.Fatalf("cached package source=%q size=%d", source, size)
	}
	// With fetch off the cached package is still used (offline): a corrupt one is a typed expand failure, never a
	// silent "installer-not-found" and never a network lookup.
	_, err := materializeFullInstallerBuild(opts, "26.6.2", "25G83", fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}})
	if err == nil || classifyFullInstallerStageError(err) != "package-expand-failed" {
		t.Fatalf("want package-expand-failed from the cached package route, got %v", err)
	}
	if errors.Is(err, errFullInstallerCatalogMiss) {
		t.Fatalf("cached route must not reach the catalog: %v", err)
	}
}

func TestFullInstallerDryRunReportsLocalSourceAndSize(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(tmp, "no-apps"))
	old, _ := os.Getwd()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	manifest := filepath.Join(tmp, "targets.json")
	if err := os.WriteFile(manifest, []byte(`[{"version":"27.2","build":"26B123","source_type":"full-installer"},{"version":"26.6.2","build":"25G83","source_type":"full-installer"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := fullInstallerStageOptions{
		platform: "macos", manifest: manifest, workDir: filepath.Join(tmp, "diff"), kernelDir: filepath.Join(tmp, "kernel"),
		cacheDir: filepath.Join(tmp, "cache"), all: true, dryRun: true, freeGB: 500, minFreeGB: 1,
	}
	_, pkgPath, _ := fullInstallerPackageStagePaths(opts, "25G83")
	if err := os.MkdirAll(filepath.Dir(pkgPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkgPath, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() { runErr = runVariantFullInstallerStage(opts) })
	if runErr != nil {
		t.Fatal(runErr)
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 2 || !strings.Contains(lines[0], "(25G83)") || !strings.Contains(lines[0], "source=cached-package size_bytes=4096") {
		t.Fatalf("local-source build must plan first and report its source: %s", out)
	}
	if !strings.Contains(lines[1], "(26B123)") || !strings.Contains(lines[1], "source=fetch size_bytes=unresolved") {
		t.Fatalf("remote build must report an unresolved fetch source offline: %s", out)
	}
}

func TestFullInstallerAlreadyStagedBuildIsSkippedNotBlocked(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work", "variant-diff")
	t.Setenv("APPLEWORM_DIFF_WORKDIR", work)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(tmp, "no-apps"))
	old, _ := os.Getwd()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	root := fixtureOTAInstallerRoot(t, tmp)
	var pattern string
	var calls int
	oldExtract := runFullInstallerIPSWOTAExtract
	t.Cleanup(func() { runFullInstallerIPSWOTAExtract = oldExtract })
	stubOTAExtract(t, "26A434", []string{"System/Library/dyld/dyld_shared_cache_arm64e"}, &pattern, &calls)
	opts := fullInstallerStageOptions{
		platform: "macos", workDir: work, kernelDir: filepath.Join(tmp, "work", "variant-kernel"), cacheDir: filepath.Join(tmp, "cache"),
		all: true, freeGB: 500, minFreeGB: 1, timeout: time.Second,
	}
	need := fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true}}
	if _, err := materializeFullInstallerFromRoot(opts, root, "26A434", need); err != nil {
		t.Fatalf("seed staging: %v", err)
	}
	manifest := filepath.Join(tmp, "targets.json")
	if err := os.WriteFile(manifest, []byte(`[{"version":"27.0.1","build":"26A434","source_type":"full-installer"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.manifest = manifest
	// -all stages dyld+kernelcache; give the build a kernelcache so every required input is satisfied.
	kdir := filepath.Join(tmp, "work", "variant-kernel", "26A434")
	if err := os.MkdirAll(kdir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kdir, "kernelcache.release.fixture"), []byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	calls = 0
	var runErr error
	out := captureStdout(t, func() { runErr = runVariantFullInstallerStage(opts) })
	if runErr != nil || calls != 0 {
		t.Fatalf("satisfied build must not be re-materialized: err=%v calls=%d out=%s", runErr, calls, out)
	}
	if !strings.Contains(out, "OK_FULL_INSTALLER: 26A434") || strings.Contains(out, "BLOCKED_FULL_INSTALLER") || !strings.Contains(out, "skipped=1 planned=0 blocked=0") {
		t.Fatalf("satisfied build must be skipped, not blocked: %s", out)
	}
}

func TestFullInstallerOTAPatternRewriteRejectsUnexpectedShapes(t *testing.T) {
	for _, bad := range []string{
		`/usr/sbin/[^/]+$`,              // not ^( ... )$
		`^(/usr/sbin/[^/]+|usr/bin/x)$`, // second alternative has no leading slash
		`^(/usr/(sbin|libexec)/x$`,      // unbalanced
	} {
		if got, err := fullInstallerOTAPatternFromAbsolute(bad); err == nil {
			t.Errorf("%q rewrote to %q, want an error", bad, got)
		}
	}
	got, err := fullInstallerOTAPatternFromAbsolute(`^(/usr/sbin/[^/]+|/a/[]/]x|/b/(c|/d)\.e)$`)
	if err != nil || got != `^(usr/sbin/[^/]+|a/[]/]x|b/(c|/d)\.e)$` {
		t.Fatalf("got %q err=%v: nested alternation, bracket members and escapes must be left untouched", got, err)
	}
}
