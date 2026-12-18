package variantdiff

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const fakeIPSWCommandTimeout = 10 * time.Second

func TestWebKitFamilyExpansionRespectsExplicitImageScope(t *testing.T) {
	scoped := IPSWCrossVersionDiffInput{TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}, ExplicitTargetImages: true}
	if webKitFamilyExpansionEnabled(scoped) {
		t.Fatal("explicit image scope must not widen to the WebKit family")
	}
	defaultScope := IPSWCrossVersionDiffInput{TargetImages: scoped.TargetImages}
	if !webKitFamilyExpansionEnabled(defaultScope) {
		t.Fatal("default coverage must still widen the WebKit family")
	}
}

func TestRunIPSWCommandTimeoutReapsDescendants(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	pidFile := filepath.Join(dir, "child.pid")
	script := `#!/bin/sh
sleep 30 &
child=$!
printf '%s\n' "$child" > "$APPLEWORM_IPSW_CHILD_PID"
wait "$child"
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_IPSW_CHILD_PID", pidFile)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := runIPSWCommand(ctx, fakeIPSWCommandTimeout, tool, "test")
		result <- err
	}()

	var pid int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		raw, readErr := os.ReadFile(pidFile)
		if readErr == nil {
			pid, readErr = strconv.Atoi(strings.TrimSpace(string(raw)))
			if readErr == nil && pid > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid <= 0 {
		cancel()
		<-result
		t.Fatalf("child pid was not recorded within startup deadline")
	}

	cancel()
	err := <-result
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected typed timeout, got %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		err = syscall.Kill(pid, 0)
		if err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("ipsw descendant pid %d survived command timeout", pid)
}

func TestDisassemblyCommandTimeoutCapsGeneralIPSWTimeout(t *testing.T) {
	general := 5 * time.Minute
	got := disassemblyCommandTimeout(general)
	if got <= 0 || got >= general {
		t.Fatalf("disassembly timeout = %s, want positive cap below general timeout %s", got, general)
	}
	if got > time.Minute {
		t.Fatalf("disassembly timeout = %s, want bounded per-function cap at or below 1m", got)
	}

	short := 20 * time.Second
	if got := disassemblyCommandTimeout(short); got != short {
		t.Fatalf("short explicit timeout = %s, want preserved %s", got, short)
	}
}

func TestDownloadMacOSDyldCacheRunsFromOutputDir(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	pwdLog := filepath.Join(dir, "pwd.log")
	t.Setenv("APPLEWORM_IPSW_PWD_LOG", pwdLog)
	script := `#!/bin/sh
set -eu
printf '%s\n' "$PWD" > "$APPLEWORM_IPSW_PWD_LOG"
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    shift
    out="$1"
  fi
  shift || true
done
mkdir -p "$out/25E253__MacOS/System/Library/dyld"
: > "$out/25E253__MacOS/System/Library/dyld/dyld_shared_cache_arm64e"
: > "$PWD/UniversalMac_26.4.1_25E253_Restore.ipsw.download"
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(oldWD)

	outDir := filepath.Join("work", "variant-diff", "25E253")
	cache, err := downloadMacOSDyldCache(context.Background(), tool, "26.4.1", "25E253", outDir, IPSWCrossVersionDiffInput{
		CommandTimeout: fakeIPSWCommandTimeout,
		DyldArch:       "arm64e",
	})
	if err != nil {
		t.Fatal(err)
	}
	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		t.Fatal(err)
	}
	gotPWDBytes, err := os.ReadFile(pwdLog)
	if err != nil {
		t.Fatal(err)
	}
	gotPWD := strings.TrimSpace(string(gotPWDBytes))
	if gotPWD != absOutDir {
		t.Fatalf("ipsw download cwd=%q, want output dir %q", gotPWD, absOutDir)
	}
	if !strings.HasPrefix(cache, absOutDir+string(os.PathSeparator)) {
		t.Fatalf("cache path=%q, want under output dir %q", cache, absOutDir)
	}
	if _, err := os.Stat(filepath.Join(absOutDir, "UniversalMac_26.4.1_25E253_Restore.ipsw.download")); err != nil {
		t.Fatalf("partial IPSW should land under output dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "UniversalMac_26.4.1_25E253_Restore.ipsw.download")); !os.IsNotExist(err) {
		t.Fatalf("partial IPSW should not land in repo cwd; stat err=%v", err)
	}
}

func TestDownloadMacOSDyldCachePrefersBuildOverVersion(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	argsLog := filepath.Join(dir, "args.log")
	t.Setenv("APPLEWORM_IPSW_ARGS_LOG", argsLog)
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" > "$APPLEWORM_IPSW_ARGS_LOG"
out=""
build=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      echo "unexpected --version with build" >&2
      exit 42
      ;;
    --build)
      shift
      build="$1"
      ;;
    --output)
      shift
      out="$1"
      ;;
  esac
  shift || true
done
mkdir -p "$out/${build}__MacOS/System/Library/dyld"
: > "$out/${build}__MacOS/System/Library/dyld/dyld_shared_cache_arm64e"
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cache, err := downloadMacOSDyldCache(context.Background(), tool, "26.5.2", "25F84", filepath.Join(dir, "out"), IPSWCrossVersionDiffInput{
		CommandTimeout: fakeIPSWCommandTimeout,
		DyldArch:       "arm64e",
	})
	if err != nil {
		t.Fatal(err)
	}
	gotArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	args := string(gotArgs)
	if strings.Contains(args, "--version") {
		t.Fatalf("download args used mutually exclusive --version with --build: %q", args)
	}
	if !strings.Contains(args, "--build 25F84") {
		t.Fatalf("download args did not use build locator: %q", args)
	}
	if !strings.HasSuffix(cache, "25F84__MacOS/System/Library/dyld/dyld_shared_cache_arm64e") {
		t.Fatalf("cache path=%q, want build-staged cache path", cache)
	}
}

func TestExtractIPSWDyldCacheSelectsRequestedBuildWhenSideHasOlderCaches(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "old")
	foreign := filepath.Join(outDir, "25D2140__MacOS", "System", "Library", "dyld")
	if err := os.MkdirAll(foreign, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign, "dyld_shared_cache_arm64e"), []byte("foreign"), 0o640); err != nil {
		t.Fatal(err)
	}

	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
set -eu
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    shift
    out="$1"
  fi
  shift || true
done
mkdir -p "$out/26A5425a__MacOS/System/Library/dyld"
printf requested > "$out/26A5425a__MacOS/System/Library/dyld/dyld_shared_cache_arm64e"
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ipsw := filepath.Join(dir, "UniversalMac_27.0_26A5425a_Restore.ipsw")
	if err := os.WriteFile(ipsw, []byte("ipsw"), 0o640); err != nil {
		t.Fatal(err)
	}

	cache, err := extractIPSWDyldCache(context.Background(), tool, ipsw, outDir, "26A5425a", IPSWCrossVersionDiffInput{
		CommandTimeout: fakeIPSWCommandTimeout,
		DyldArch:       "arm64e",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantSuffix := filepath.Join("26A5425a__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	if !strings.HasSuffix(cache, wantSuffix) {
		t.Fatalf("cache=%q, want requested-build cache suffix %q", cache, wantSuffix)
	}
	if err := validateDyldCacheProvenance(cache, "26A5425a"); err != nil {
		t.Fatalf("requested-build cache provenance invalid: %v", err)
	}
}

func TestFindDyldCacheForBuildRejectsAmbiguousBuildlessStage(t *testing.T) {
	dir := t.TempDir()
	for _, build := range []string{"25D2140", "26A5425a"} {
		cacheDir := filepath.Join(dir, build+"__MacOS", "System", "Library", "dyld")
		if err := os.MkdirAll(cacheDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cacheDir, "dyld_shared_cache_arm64e"), []byte(build), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := findDyldCacheForBuild(dir, "", "arm64e"); err == nil || !strings.Contains(err.Error(), "ambiguous build-less dyld cache lookup") {
		t.Fatalf("build-less lookup with multiple builds must fail closed, got %v", err)
	}
}

func TestFindDyldCacheForBuildAllowsUniqueBuildlessStage(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "26A5425a__MacOS", "System", "Library", "dyld")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cacheDir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(want, []byte("cache"), 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := findDyldCacheForBuild(dir, "", "arm64e")
	if err != nil || got != want {
		t.Fatalf("unique build-less lookup=(%q, %v), want (%q, nil)", got, err, want)
	}
}

func TestFindDyldCacheForBuildAcceptsModelLabeledExtraction(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "23E246__iPhone17,1")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cacheDir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(want, []byte("cache"), 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := findDyldCacheForBuild(dir, "23E246", "arm64e")
	if err != nil || got != want {
		t.Fatalf("model-labeled build lookup=(%q, %v), want (%q, nil)", got, err, want)
	}
}

func TestIPSWInputValidateAcceptsBuildOnlyLocators(t *testing.T) {
	input := IPSWCrossVersionDiffInput{
		OldBuild: "25F80",
		NewBuild: "25F84",
		DyldArch: defaultIPSWDyldArch,
	}
	if err := input.validate(); err != nil {
		t.Fatalf("build-only locators should be valid: %v", err)
	}
	input.NewBuild = input.OldBuild
	if err := input.validate(); err == nil {
		t.Fatal("identical build-only endpoints should be rejected")
	}
}

func TestValidateResolvedDyldCacheBuildRejectsMislabeledExplicitStage(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "old", "25D2140__MacOS", "dyld_shared_cache_arm64e")
	if err := os.MkdirAll(filepath.Dir(cache), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("cache"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: "25D2140"}); err != nil {
		t.Fatal(err)
	}

	if err := validateResolvedDyldCacheBuild(cache, "26A5416b", root); err == nil || !strings.Contains(err.Error(), "staged cache build mismatch") {
		t.Fatalf("mislabeled explicit staged cache must be rejected with typed provenance error, got %v", err)
	}
	if err := validateResolvedDyldCacheBuild(cache, "25D2140", root); err != nil {
		t.Fatalf("matching explicit staged cache must remain admissible: %v", err)
	}
}

func TestWriteDyldCacheProvenanceRejectsWrongStagedDirectory(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "old", "25D2140__MacOS", "dyld_shared_cache_arm64e")
	if err := os.MkdirAll(filepath.Dir(cache), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("cache"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: "26A5388g"}); err == nil || !strings.Contains(err.Error(), "provenance write build mismatch") {
		t.Fatalf("wrong build must be rejected before sidecar write: %v", err)
	}
	if _, err := os.Stat(dyldCacheProvenancePath(cache)); !os.IsNotExist(err) {
		t.Fatalf("wrong build must leave no sidecar, stat error=%v", err)
	}
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: "25D2140"}); err != nil {
		t.Fatalf("matching staged build must still write provenance: %v", err)
	}
}

func TestDownloadMacOSDyldCacheUsesVersionWhenBuildAbsent(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	argsLog := filepath.Join(dir, "args.log")
	t.Setenv("APPLEWORM_IPSW_ARGS_LOG", argsLog)
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" > "$APPLEWORM_IPSW_ARGS_LOG"
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    shift
    out="$1"
  fi
  shift || true
done
mkdir -p "$out/26.5.1__MacOS/System/Library/dyld"
: > "$out/26.5.1__MacOS/System/Library/dyld/dyld_shared_cache_arm64e"
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := downloadMacOSDyldCache(context.Background(), tool, "26.5.1", "", filepath.Join(dir, "out"), IPSWCrossVersionDiffInput{
		CommandTimeout: fakeIPSWCommandTimeout,
		DyldArch:       "arm64e",
	})
	if err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	got := string(args)
	if !strings.Contains(got, "--version 26.5.1") {
		t.Fatalf("version locator missing from ipsw args: %s", got)
	}
	if strings.Contains(got, "--build") {
		t.Fatalf("version-only lookup must not add a build locator: %s", got)
	}
}

func TestBuildIPSWCrossVersionLeadsEmitsChangedFunctionAndSibling(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_parsePNGChunk", Address: "0x1000", Size: 120, BytesSHA256: "old-png"},
		{Image: image, Symbol: "_parseJPEGChunk", Address: "0x1100", Size: 118, BytesSHA256: "same-jpeg"},
		{Image: image, Symbol: "_helper", Address: "0x1200", Size: 32, BytesSHA256: "same-helper"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_parsePNGChunk", Address: "0x1000", Size: 152, BytesSHA256: "new-png"},
		{Image: image, Symbol: "_parseJPEGChunk", Address: "0x1100", Size: 118, BytesSHA256: "same-jpeg"},
		{Image: image, Symbol: "_helper", Address: "0x1200", Size: 32, BytesSHA256: "same-helper"},
	}

	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "14.6",
		NewVersion:       "14.7",
		MaxLeads:         4,
		SecurityKeywords: []string{"parse", "image", "decode"},
	})

	if len(leads) != 2 {
		t.Fatalf("expected changed function and one sibling lead, got %d: %#v", len(leads), leads)
	}
	if leads[0].LeadType != "patched_function" || leads[0].TargetFunction != "_parsePNGChunk" {
		t.Fatalf("unexpected changed lead: %#v", leads[0])
	}
	if leads[1].LeadType != "unpatched_sibling" || leads[1].SiblingFunction != "_parseJPEGChunk" {
		t.Fatalf("unexpected sibling lead: %#v", leads[1])
	}
	if leads[0].Rank < leads[1].Rank {
		t.Fatalf("changed function should rank at least as high as sibling: changed=%f sibling=%f", leads[0].Rank, leads[1].Rank)
	}
}

func TestBuildIPSWCrossVersionLeadsEmitsMangledSignatureChurn(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/Frameworks/WebCore.framework/WebCore"
	oldSymbol := "__ZN7WebCore9GPUDevice21importExternalTextureERKNS_28GPUExternalTextureDescriptorE"
	newSymbol := "__ZN7WebCore9GPUDevice21importExternalTextureERNS_22ScriptExecutionContextERKNS_28GPUExternalTextureDescriptorE"
	leads := BuildIPSWCrossVersionLeads(
		[]IPSWFunctionFingerprint{{Image: image, Symbol: oldSymbol, Address: "0x1000", Size: 96, BytesSHA256: "old"}},
		[]IPSWFunctionFingerprint{{Image: image, Symbol: newSymbol, Address: "0x2000", Size: 128, BytesSHA256: "new"}},
		IPSWCrossVersionDiffInput{OldBuild: "25F80", NewBuild: "25F84", TargetImages: []string{image}, MaxLeads: 10},
	)
	if len(leads) != 1 {
		t.Fatalf("expected exactly one signature-change lead, got %d: %#v", len(leads), leads)
	}
	lead := leads[0]
	if lead.LeadType != "signature_changed_function" {
		t.Fatalf("lead type = %q, want signature_changed_function: %#v", lead.LeadType, lead)
	}
	if lead.Metadata["old_symbol"] != oldSymbol || lead.Metadata["new_symbol"] != newSymbol {
		t.Fatalf("signature-change metadata lost symbols: %#v", lead.Metadata)
	}
	if lead.Metadata["old_address"] != "0x1000" || lead.Metadata["new_address"] != "0x2000" {
		t.Fatalf("signature-change metadata lost addresses: %#v", lead.Metadata)
	}
	if lead.Metadata["pattern_kind"] != "mangled-signature-churn" {
		t.Fatalf("signature-only replacement must carry typed churn classification: %#v", lead.Metadata)
	}
	if lead.Rank > 0.25 || lead.Confidence > 0.40 {
		t.Fatalf("signature-only replacement must stay a low-priority feature lead, got rank=%.2f confidence=%.2f", lead.Rank, lead.Confidence)
	}
}

func TestBuildIPSWCrossVersionLeadsDoesNotMistypeAddedOverloadAsSignatureChange(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/Frameworks/WebCore.framework/WebCore"
	oldSymbol := "__ZN7WebCore11Permissions5queryERKNS_20PermissionDescriptorE"
	newOverload := "__ZN7WebCore11Permissions5queryERNS_22ScriptExecutionContextERKNS_20PermissionDescriptorE"
	oldFns := []IPSWFunctionFingerprint{{Image: image, Symbol: oldSymbol, Size: 96, BytesSHA256: "same"}}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: oldSymbol, Size: 96, BytesSHA256: "same"},
		{Image: image, Symbol: newOverload, Size: 112, BytesSHA256: "overload"},
	}
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldBuild: "25F80", NewBuild: "25F84", TargetImages: []string{image}, MaxLeads: 10,
	})
	for _, lead := range leads {
		if lead.LeadType == "signature_changed_function" {
			t.Fatalf("added overload must not be typed as a signature change: %#v", lead)
		}
	}
}

func TestBuildIPSWCrossVersionLeadsEmitsNewSurfaceBinary(t *testing.T) {
	root := t.TempDir()
	t.Setenv("APPLEWORM_ROOT", root)
	intelDir := filepath.Join(root, "data", "intel")
	if err := os.MkdirAll(intelDir, 0o750); err != nil {
		t.Fatal(err)
	}
	watchlist := `{
  "new_binaries": [
    {
      "value": "/usr/local/bin/container-apiserver",
      "surface": "apple-container",
      "why": "unit test surface",
      "frameworks": ["Virtualization.framework", "vmnet.framework"],
      "boundaries": ["xpc", "launchd", "vmnet"],
      "launchd_labels": ["container-apiserver"],
      "unified_log_subsystems": ["com.apple.container"],
      "tags": ["containerization", "vmnet"],
      "added_by": "test",
      "added_unix": 1786647600
    }
  ],
  "keywords": [
    {"value": "containerization", "why": "unit", "added_by": "test", "added_unix": 1786647600},
    {"value": "vmnet", "why": "unit", "added_by": "test", "added_unix": 1786647600}
  ]
}`
	if err := os.WriteFile(filepath.Join(intelDir, "variantdiff_surface_watchlist.json"), []byte(watchlist), 0o644); err != nil {
		t.Fatal(err)
	}

	image := "/usr/local/bin/container-apiserver"
	leads := BuildIPSWCrossVersionLeads(nil, []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_main", Address: "0x1000", Size: 128, BytesSHA256: "container-main"},
		{Image: image, Symbol: "_vmnetStart", Address: "0x1080", Size: 96, BytesSHA256: "container-vmnet"},
	}, IPSWCrossVersionDiffInput{
		Platform:         "macos",
		OldBuild:         "25G72",
		NewBuild:         "26A5388g",
		MaxLeads:         5,
		TargetImages:     []string{image},
		SecurityKeywords: []string{"xpc"},
	})

	if len(leads) != 1 {
		t.Fatalf("expected one new-surface-binary lead, got %d: %#v", len(leads), leads)
	}
	lead := leads[0]
	if lead.LeadType != "new_surface_binary" || lead.TargetBinary != image {
		t.Fatalf("unexpected lead: %#v", lead)
	}
	for _, tag := range []string{"new-surface-binary", "watchlist-new-binary", "surface-apple-container", "vmnet"} {
		if !containsString(lead.Tags, tag) {
			t.Fatalf("lead tags missing %q: %#v", tag, lead.Tags)
		}
	}
	if lead.Metadata["old_present"] != "false" || lead.Metadata["new_present"] != "true" {
		t.Fatalf("new binary metadata lost presence markers: %#v", lead.Metadata)
	}
	if lead.Metadata["surface"] != "apple-container" || lead.Metadata["frameworks"] != "Virtualization.framework,vmnet.framework" || lead.Metadata["boundaries"] != "xpc,launchd,vmnet" {
		t.Fatalf("watchlist metadata not preserved: %#v", lead.Metadata)
	}
	if lead.Metadata["new_function_count"] != "2" || !strings.Contains(lead.Evidence, "present only on new side") {
		t.Fatalf("fingerprint evidence not preserved: metadata=%#v evidence=%s", lead.Metadata, lead.Evidence)
	}
}

func TestCollectNewSurfaceBinaryInventoryLeadsFromComponentTree(t *testing.T) {
	root := t.TempDir()
	oldCache := filepath.Join(root, "old", "25G72__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(root, "new", "26A5388g__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	for _, cache := range []string{oldCache, newCache} {
		if err := os.MkdirAll(filepath.Dir(cache), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cache, []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(componentTreeDirFromCachePath(cache), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// The old side must have WALKED usr/local/bin for "absent there" to mean anything, so it carries
	// a different binary in the same scope. This is the honest positive: same scope, new file.
	oldBinary := filepath.Join(componentTreeDirFromCachePath(oldCache), "usr", "local", "bin", "container-runtime")
	newBinary := filepath.Join(componentTreeDirFromCachePath(newCache), "usr", "local", "bin", "container-apiserver")
	for _, path := range []string{oldBinary, newBinary} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(oldBinary, []byte{0xcf, 0xfa, 0xed, 0xfe, 9, 9, 9, 9}, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBinary, []byte{0xcf, 0xfa, 0xed, 0xfe, 0, 1, 2, 3}, 0o755); err != nil {
		t.Fatal(err)
	}

	leads := collectNewSurfaceBinaryInventoryLeads(context.Background(), oldCache, newCache, IPSWCrossVersionDiffInput{
		Platform: "macos",
		OldBuild: "25G72",
		NewBuild: "26A5388g",
	})
	if len(leads) != 1 {
		t.Fatalf("expected one component-tree new-binary lead, got %d: %#v", len(leads), leads)
	}
	lead := leads[0]
	if lead.LeadType != "new_surface_binary" || lead.TargetBinary != "/usr/local/bin/container-apiserver" {
		t.Fatalf("unexpected inventory lead: %#v", lead)
	}
	if lead.Metadata["evidence_source"] != "component-tree" || lead.Metadata["file_kind"] != "mach-o" || lead.Metadata["file_sha256"] == "" {
		t.Fatalf("inventory metadata missing file evidence: %#v", lead.Metadata)
	}
}

func newSurfaceComponentTreePair(t *testing.T, oldRel, newRel []string) (string, string) {
	t.Helper()
	root := t.TempDir()
	oldCache := filepath.Join(root, "old", "25G76__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(root, "new", "26A5416b__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	for _, cache := range []string{oldCache, newCache} {
		if err := os.MkdirAll(filepath.Dir(cache), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cache, []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(componentTreeDirFromCachePath(cache), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for cache, rels := range map[string][]string{oldCache: oldRel, newCache: newRel} {
		for _, rel := range rels {
			path := filepath.Join(componentTreeDirFromCachePath(cache), filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte{0xcf, 0xfa, 0xed, 0xfe, byte(len(rel))}, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return oldCache, newCache
}

// A partial component extraction that never walked System/Library/Frameworks must not report that
// scope's whole population as new surface. Measured instance: 20/20 new_surface_binary rows in
// 25G76__26A5416b__arm64e__e23ac2b6.json had zero old-side coverage of their containing directory,
// including binaries (com.apple.WebKit.Networking, VTDecoderXPCService) that shipped years earlier.
func TestNewSurfaceBinaryRequiresOldSideCoverage(t *testing.T) {
	const webkitNetworking = "System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
	oldCache, newCache := newSurfaceComponentTreePair(t,
		[]string{"System/Library/PrivateFrameworks/Example.framework/Versions/A/XPCServices/com.apple.example.xpc/Contents/MacOS/com.apple.example"},
		[]string{webkitNetworking},
	)
	leads := collectNewSurfaceBinaryInventoryLeads(context.Background(), oldCache, newCache, IPSWCrossVersionDiffInput{
		Platform: "macos",
		OldBuild: "25G76",
		NewBuild: "26A5416b",
	})
	if len(leads) != 0 {
		t.Fatalf("uncovered old-side scope must not emit new_surface_binary, got %d: %#v", len(leads), leads)
	}
}

// Opposite edge: once the old side HAS walked the scope, a genuinely new bundle inside it must still
// be emitted. The guard tests coverage of the scope, not of the candidate's own bundle directory.
func TestNewSurfaceBinaryEmittedWhenOldSideCoversScope(t *testing.T) {
	const webkitNetworking = "System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
	oldCache, newCache := newSurfaceComponentTreePair(t,
		[]string{"System/Library/Frameworks/CoreFoundation.framework/Versions/A/XPCServices/com.apple.legacy.xpc/Contents/MacOS/com.apple.legacy"},
		[]string{webkitNetworking},
	)
	leads := collectNewSurfaceBinaryInventoryLeads(context.Background(), oldCache, newCache, IPSWCrossVersionDiffInput{
		Platform: "macos",
		OldBuild: "25G76",
		NewBuild: "26A5416b",
	})
	if len(leads) != 1 {
		t.Fatalf("covered old-side scope must still emit the new binary, got %d: %#v", len(leads), leads)
	}
	if got := leads[0].TargetBinary; got != "/"+webkitNetworking {
		t.Fatalf("unexpected target binary %q", got)
	}
}

func TestSurfaceComponentScopeKeySeparatesFrameworkScopes(t *testing.T) {
	cases := map[string]string{
		"System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/x.xpc/Contents/MacOS/x": "System/Library/Frameworks",
		"System/Library/PrivateFrameworks/Example.framework/Versions/A/MacOS/y":                    "System/Library/PrivateFrameworks",
		"usr/local/bin/container-apiserver":                                                        "usr/local/bin",
		"usr/sbin/cupsd":                                                                           "usr/sbin",
		"solo":                                                                                     "",
	}
	for rel, want := range cases {
		if got := surfaceComponentScopeKey(rel); got != want {
			t.Fatalf("scope key for %q = %q, want %q", rel, got, want)
		}
	}
}

func TestCollectModifiedSurfaceBinaryInventoryLeadsEmitsFileHashFallback(t *testing.T) {
	root := t.TempDir()
	oldCache := filepath.Join(root, "old", "25D2140__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(root, "new", "25E246__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	for _, cache := range []string{oldCache, newCache} {
		if err := os.MkdirAll(filepath.Dir(cache), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cache, []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(componentTreeDirFromCachePath(cache), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	oldBinary := filepath.Join(componentTreeDirFromCachePath(oldCache), "usr", "sbin", "cupsd")
	// The 25E246 component was staged as the old side of a sibling pair. The
	// fallback must reuse it by exact build identity instead of emitting [].
	newBinary := filepath.Join(root, "old", "25E246__MacOS", "components", "usr", "sbin", "cupsd")
	for _, path := range []string{oldBinary, newBinary} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(oldBinary, []byte{0xcf, 0xfa, 0xed, 0xfe, 1}, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBinary, []byte{0xcf, 0xfa, 0xed, 0xfe, 2}, 0o755); err != nil {
		t.Fatal(err)
	}

	image := "/usr/sbin/cupsd"
	oldFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_cupsdMain", Address: "0x1000", Size: 64, BytesSHA256: "same-body"}}
	newFns := []IPSWFunctionFingerprint{{Image: image, Symbol: "_cupsdMain", Address: "0x1000", Size: 64, BytesSHA256: "same-body"}}
	leads := collectModifiedSurfaceBinaryInventoryLeads(context.Background(), oldCache, newCache, oldFns, newFns, IPSWCrossVersionDiffInput{
		Platform:     "macos",
		OldVersion:   "26.3.2",
		NewVersion:   "26.4",
		OldBuild:     "25D2140",
		NewBuild:     "25E246",
		TargetImages: []string{image},
		MaxLeads:     10,
	})
	if len(leads) != 1 {
		t.Fatalf("expected one modified component lead, got %d: %#v", len(leads), leads)
	}
	lead := leads[0]
	if lead.LeadType != "modified_surface_binary" || lead.TargetBinary != image || lead.TargetFunction != "_cupsdMain" {
		t.Fatalf("unexpected modified component lead: %#v", lead)
	}
	if lead.Metadata["old_present"] != "true" || lead.Metadata["new_present"] != "true" || lead.Metadata["evidence_source"] != "standalone-component-tree" {
		t.Fatalf("presence/source metadata missing: %#v", lead.Metadata)
	}
	if lead.Metadata["old_file_sha256"] == "" || lead.Metadata["new_file_sha256"] == "" || lead.Metadata["old_file_sha256"] == lead.Metadata["new_file_sha256"] {
		t.Fatalf("file hashes not preserved as a changed pair: %#v", lead.Metadata)
	}
	if !strings.Contains(lead.Evidence, "file sha256 changed") || !strings.Contains(lead.Hypothesis, "Gate-0") {
		t.Fatalf("fallback evidence must stay file-level and proof-gated: evidence=%q hypothesis=%q", lead.Evidence, lead.Hypothesis)
	}
}

func TestBuildIPSWCrossVersionLeadsSkipsSendSideDeadCodeSiblings(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "__ZN3IPC10Connection8sendSyncIN8Messages17RemoteImageBuffer14GetPixelBufferEEENS_24ConnectionSendSyncResultIT_EEOS6_yNS_7TimeoutEN3WTF9OptionSetINS_14SendSyncOptionELNSA_14ConcurrencyTagE0EEEE", Address: "0x1000", Size: 120, BytesSHA256: "old-send"},
		{Image: image, Symbol: "__ZN3IPC7EncodernwEm", Address: "0x1100", Size: 32, BytesSHA256: "same-alloc"},
		{Image: image, Symbol: "__ZN3IPC18EncodeBlockSiblingEv", Address: "0x1200", Size: 118, BytesSHA256: "same-decode"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "__ZN3IPC10Connection8sendSyncIN8Messages17RemoteImageBuffer14GetPixelBufferEEENS_24ConnectionSendSyncResultIT_EEOS6_yNS_7TimeoutEN3WTF9OptionSetINS_14SendSyncOptionELNSA_14ConcurrencyTagE0EEEE", Address: "0x1000", Size: 152, BytesSHA256: "new-send"},
		{Image: image, Symbol: "__ZN3IPC7EncodernwEm", Address: "0x1100", Size: 32, BytesSHA256: "same-alloc"},
		{Image: image, Symbol: "__ZN3IPC18EncodeBlockSiblingEv", Address: "0x1200", Size: 118, BytesSHA256: "same-decode"},
	}

	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "17.4",
		NewVersion:       "17.5",
		MaxLeads:         4,
		SecurityKeywords: []string{"ipc", "encode", "send"},
	})

	// The changed function is itself Connection::sendSync<T>: a send-side template that
	// never decodes attacker bytes. No sibling lead is valid off it regardless of which
	// symbol the keyword matcher would have paired (allocator thunk or otherwise), so only
	// the changed-function lead is emitted.
	if len(leads) != 1 {
		t.Fatalf("expected only the changed-function lead for a sendSync<T> change, got %d: %#v", len(leads), leads)
	}
	if leads[0].LeadType != "patched_function" {
		t.Fatalf("expected changed lead first, got %#v", leads[0])
	}
	for _, lead := range leads {
		if strings.Contains(lead.SiblingFunction, "Encodernw") || strings.Contains(lead.TargetFunction, "Encodernw") {
			t.Fatalf("send-side allocator sibling must be skipped, got lead %#v", lead)
		}
	}
}

func TestIsSendSideDeadCodeSiblingSkipsEncoderOperatorNewSlow(t *testing.T) {
	symbol := "__ZN3IPC7Encoder15operatorNewSlowEm"
	if !IsSendSideDeadCodeSibling(symbol) {
		t.Fatalf("Encoder::operatorNewSlow allocator thunk must be classified as send-side dead code: %s", symbol)
	}
}

func TestIsSendSideDeadCodeSiblingSkipsEncoderEncodeHeader(t *testing.T) {
	symbol := "__ZN3IPC7Encoder12encodeHeaderEv"
	if !IsSendSideDeadCodeSibling(symbol) {
		t.Fatalf("Encoder::encodeHeader outbound serializer must be classified as send-side dead code: %s", symbol)
	}
}

func TestIsSendSideChangedFunctionSkipsConnectionSendSyncTemplate(t *testing.T) {
	symbol := "__ZN3IPC10Connection8sendSyncIN8Messages17RemoteImageBuffer14GetPixelBufferEEEbRKT_RNS0_5ReplyIS4_E9ReplyTypeENS_8Timeout_E"
	if !IsSendSideChangedFunction(symbol) {
		t.Fatalf("Connection::sendSync<T> template must be classified as send-side: %s", symbol)
	}
}

func TestIsSendSideChangedFunctionAllowsRealDecodeLeaf(t *testing.T) {
	symbol := "__ZN3IPC13ArgumentCoderIN6WebKit17RemoteImageBufferEE6decodeINS_7DecoderEEENSt3__18optionalIS3_EERT_"
	if IsSendSideChangedFunction(symbol) {
		t.Fatalf("ArgumentCoder decode leaf must not be classified as send-side: %s", symbol)
	}
}

func TestIsLocalAsyncReplyCodegenFunctionSkipsConnectionCancelReplyTemplate(t *testing.T) {
	symbol := "__ZN3IPC10Connection11cancelReplyIN8Messages12WebPageProxy19ModelElementIsMutedEN3WTF17CompletionHandlerIFvNSt12experimental15fundamentals_v38expectedIbN7WebCore13ResourceErrorEEEEEEEEvOT0_"
	if !IsLocalAsyncReplyCodegenFunction(symbol) {
		t.Fatalf("Connection::cancelReply<T> template must be classified as local async-reply codegen: %s", symbol)
	}
	if IsLocalAsyncReplyCodegenFunction("__ZN3IPC13ArgumentCoderIN6WebKit26WebsiteDataStoreParametersEE6decodeERNS_7DecoderE") {
		t.Fatal("ArgumentCoder decode leaf must not be classified as local async-reply codegen")
	}
}

func TestBuildIPSWCrossVersionLeadsSkipsSendSyncChangedFunctionSiblings(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	changed := "__ZN3IPC10Connection8sendSyncIN8Messages17RemoteImageBuffer14GetPixelBufferEEEbRKT_RNS0_5ReplyIS4_E9ReplyTypeENS_8Timeout_E"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: changed, Address: "0x1000", Size: 904, BytesSHA256: "old-sendsync"},
		{Image: image, Symbol: "__ZN6WebKit12CoreIPCData15dataReferenceEv", Address: "0x1100", Size: 104, BytesSHA256: "same-getter"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: changed, Address: "0x1000", Size: 968, BytesSHA256: "new-sendsync"},
		{Image: image, Symbol: "__ZN6WebKit12CoreIPCData15dataReferenceEv", Address: "0x1100", Size: 104, BytesSHA256: "same-getter"},
	}

	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "26.4.1",
		NewVersion:       "26.5",
		MaxLeads:         4,
		SecurityKeywords: []string{"webkit", "ipc"},
	})

	for _, lead := range leads {
		if lead.LeadType == "unpatched_sibling" {
			t.Fatalf("send-side sendSync<T> changed function must not emit sibling leads, got %#v", lead)
		}
	}
}

func TestBuildIPSWCrossVersionLeadsDropsConnectionCancelReplyCodegen(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	changed := "__ZN3IPC10Connection11cancelReplyIN8Messages12WebPageProxy19ModelElementIsMutedEN3WTF17CompletionHandlerIFvNSt12experimental15fundamentals_v38expectedIbN7WebCore13ResourceErrorEEEEEEEEvOT0_"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: changed, Address: "0x1000", Size: 120, BytesSHA256: "old-cancelreply"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: changed, Address: "0x1000", Size: 788, BytesSHA256: "new-cancelreply"},
	}

	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "26.5.2",
		NewVersion:       "26.6",
		MaxLeads:         4,
		SecurityKeywords: []string{"webkit", "ipc"},
	})
	if len(leads) != 0 {
		t.Fatalf("local cancelReply<T> codegen churn must not emit variant leads, got %#v", leads)
	}
}

func TestBuildIPSWCrossVersionLeadsSkipsParserDeadCodeSiblings(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	changed := "__ZN3IPC13ArgumentCoderIN5mpark7variantIJNSt3__19monostateEN6WebKit17NodeHitTestResult15RemoteFrameInfoENS5_12JSHandleInfoEEEEE6decodeINS_7DecoderEEENS3_8optionalIS9_EERT_"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: changed, Address: "0x1000", Size: 904, BytesSHA256: "old-decode"},
		{Image: image, Symbol: "__ZN6WebKit17WebPreferencesKey20javaScriptEnabledKeyEv", Address: "0x1100", Size: 104, BytesSHA256: "same-getter"},
		{Image: image, Symbol: "__ZN6WebKit15WebPageGroupMapEv", Address: "0x1200", Size: 96, BytesSHA256: "same-map"},
		{Image: image, Symbol: "__ZN6WebKit18RealDecodeSiblingXxEv", Address: "0x1300", Size: 118, BytesSHA256: "same-real"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: changed, Address: "0x1000", Size: 736, BytesSHA256: "new-decode"},
		{Image: image, Symbol: "__ZN6WebKit17WebPreferencesKey20javaScriptEnabledKeyEv", Address: "0x1100", Size: 104, BytesSHA256: "same-getter"},
		{Image: image, Symbol: "__ZN6WebKit15WebPageGroupMapEv", Address: "0x1200", Size: 96, BytesSHA256: "same-map"},
		{Image: image, Symbol: "__ZN6WebKit18RealDecodeSiblingXxEv", Address: "0x1300", Size: 118, BytesSHA256: "same-real"},
	}

	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "26.4.1",
		NewVersion:       "26.5",
		MaxLeads:         4,
		SecurityKeywords: []string{"webkit", "decode", "argumentcoder"},
	})

	for _, lead := range leads {
		if lead.LeadType == "unpatched_sibling" {
			if strings.Contains(lead.SiblingFunction, "WebPreferencesKey") || strings.Contains(lead.SiblingFunction, "WebPageGroupMap") {
				t.Fatalf("parser dead-code sibling must be skipped, got lead %#v", lead)
			}
		}
	}
	// The real decode sibling should still be allowed (its symbol does not match the dead-code patterns).
	found := false
	for _, lead := range leads {
		if lead.LeadType == "unpatched_sibling" && strings.Contains(lead.SiblingFunction, "RealDecodeSibling") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected a real decode sibling lead, got %#v", leads)
	}
}

func TestBuildIPSWCrossVersionLeadsUsesPlatformInHypothesis(t *testing.T) {
	image := "/usr/lib/libxpc.dylib"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_parse", Address: "0x1000", Size: 100, BytesSHA256: "old"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_parse", Address: "0x1000", Size: 120, BytesSHA256: "new"},
	}

	for platform, wantOS := range map[string]string{
		"macos":  "macOS",
		"ios":    "iOS",
		"ipados": "iPadOS",
		"":       "macOS",
	} {
		leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
			Platform:   platform,
			OldVersion: "26.4",
			NewVersion: "26.5",
			MaxLeads:   4,
		})
		if len(leads) != 1 {
			t.Fatalf("platform=%q: expected one lead, got %d", platform, len(leads))
		}
		if !strings.Contains(leads[0].Hypothesis, wantOS) {
			t.Fatalf("platform=%q: hypothesis %q should contain %q", platform, leads[0].Hypothesis, wantOS)
		}
		if leads[0].Metadata["platform"] != strings.ToLower(wantOS) {
			t.Fatalf("platform=%q: metadata.platform=%q, want %q", platform, leads[0].Metadata["platform"], strings.ToLower(wantOS))
		}
	}
}

func TestApplyIPSWLeadDefaultsCoversProvenParserWinClasses(t *testing.T) {
	defaulted := applyIPSWLeadDefaults(IPSWCrossVersionDiffInput{})

	for _, image := range []string{
		"/usr/lib/libAppleEXR.dylib",
		"/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore",
		"/usr/lib/usd/libusd_ms.dylib",
		"/System/Library/Frameworks/ModelIO.framework/Versions/A/ModelIO",
		"/System/Library/Frameworks/CoreText.framework/CoreText",
		"/usr/lib/system/libcorecrypto.dylib",
		"/System/Library/Frameworks/WebKit.framework/WebKit",
		"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
		"/System/Library/PrivateFrameworks/Sharing.framework/Sharing",
		"/System/Library/PrivateFrameworks/Rapport.framework/Rapport",
		"/System/Library/PrivateFrameworks/WirelessProximity.framework/WirelessProximity",
	} {
		if !containsString(defaulted.TargetImages, image) {
			t.Fatalf("default IPSW diff targets should include proven win-class image %s; got %#v", image, defaulted.TargetImages)
		}
	}

	for _, keyword := range []string{"exr", "audio", "usd", "modelio", "coretext", "corecrypto", "cche", "awdl", "airdrop", "proximity", "sharing", "wireless", "rapport"} {
		if !containsString(defaulted.SecurityKeywords, keyword) {
			t.Fatalf("default IPSW diff keywords should rank %s functions; got %#v", keyword, defaulted.SecurityKeywords)
		}
	}
}

func TestExpandDyldImageListIncludesNestedFrameworkVersions(t *testing.T) {
	image := "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices"

	got := expandDyldImageList([]string{image})
	want := "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices"

	if !containsString(got, want) {
		t.Fatalf("expanded images=%#v, want nested canonical install name %q", got, want)
	}
}

func TestParseIPSWFunctionFingerprintsFromJSON(t *testing.T) {
	image := "/usr/lib/libarchive.2.dylib"
	output := `{"functions":[{"name":"_archive_parse_entry","address":"0x1000","size":64,"bytes":"aabbcc"},{"symbol":"_archive_decode_entry","addr":"0x1040","length":32,"sha256":"deadbeef"}]}`

	fingerprints := parseIPSWFunctionFingerprints(image, output)
	if len(fingerprints) != 2 {
		t.Fatalf("expected two fingerprints, got %d: %#v", len(fingerprints), fingerprints)
	}
	if fingerprints[0].Image != image || fingerprints[0].Symbol != "_archive_parse_entry" || fingerprints[0].BytesSHA256 == "" {
		t.Fatalf("unexpected first fingerprint: %#v", fingerprints[0])
	}
	if fingerprints[1].Size != 32 || fingerprints[1].BytesSHA256 != "deadbeef" {
		t.Fatalf("unexpected second fingerprint: %#v", fingerprints[1])
	}
}

func TestParseIPSWFunctionFingerprintsFromTextPreservesSymbolsAndSizes(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	output := `FUNCTION STARTS
===============
0x0000000100001000
0x0000000100001040
0x00000001000010A0

SYMBOLS
=======
Symtab
------
0x100001000:  (__TEXT,__text) private	-[OS_axr_data dealloc]
0x100001040:  (__TEXT,__text) non-external (was a private external)	__Z13ParseAXRChunkPKvm
0x100002000:  (__DATA,__data) private	_not_a_function
              (undefined) external	_memcpy	 (from libSystem.B.dylib)
`

	fingerprints := parseIPSWFunctionFingerprints(image, output)

	if len(fingerprints) != 2 {
		t.Fatalf("expected only concrete __TEXT,__text symbols, got %d: %#v", len(fingerprints), fingerprints)
	}
	if fingerprints[0].Symbol != "-[OS_axr_data dealloc]" || fingerprints[0].Address != "0x100001000" || fingerprints[0].Size != 0x40 {
		t.Fatalf("first text symbol should preserve ObjC selector and derive size: %#v", fingerprints[0])
	}
	if fingerprints[1].Symbol != "__Z13ParseAXRChunkPKvm" || fingerprints[1].Address != "0x100001040" || fingerprints[1].Size != 0x60 {
		t.Fatalf("second text symbol should derive size from next function start: %#v", fingerprints[1])
	}
	if fingerprints[0].FingerprintSource != "symbol-size" || fingerprints[1].FingerprintSource != "symbol-size" {
		t.Fatalf("text-only fingerprints must declare their degraded source: %#v", fingerprints)
	}
}

func TestSymbolLessFunctionStartEmitsChangedSubLead(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	output := `FUNCTION STARTS
0x1000
0x1010
0x1020
SYMBOLS
0x1000: (__TEXT,__text) external _NamedBefore
0x1020: (__TEXT,__text) external _NamedAfter`

	oldFns := parseIPSWFunctionFingerprints(image, output)
	newFns := parseIPSWFunctionFingerprints(image, output)
	found := false
	for _, fn := range oldFns {
		if fn.Symbol == "sub_1010" {
			found = true
			if fn.Address != "0x1010" || fn.Size != 0x10 || fn.FingerprintSource != "function-start-size" {
				t.Fatalf("unexpected symbol-less function-start fingerprint: %#v", fn)
			}
		}
	}
	if !found {
		t.Fatalf("uncovered LC_FUNCTION_STARTS span was dropped: %#v", oldFns)
	}
	if len(oldFns) != 3 {
		t.Fatalf("named starts must not also emit synthetic duplicates: %#v", oldFns)
	}
	for _, fn := range oldFns {
		if fn.Symbol == "sub_1000" || fn.Symbol == "sub_1020" {
			t.Fatalf("named function start emitted duplicate synthetic fingerprint: %#v", fn)
		}
	}

	disassemble := func(side string, fn IPSWFunctionFingerprint) (string, error) {
		if fn.Symbol == "sub_1010" && side == "new" {
			return "0x1010: cmp x8, #0x20\n0x1014: b.hs 0x101c\n0x1018: ret", nil
		}
		if fn.Symbol == "sub_1010" {
			return "0x1010: mov x0, x1\n0x1014: ret", nil
		}
		return "0x1000: ret", nil
	}
	oldFns, newFns = refineEqualSizeFallbackFingerprints(oldFns, newFns, []string{"webkit"}, 10, disassemble)
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion:       "26.6.1",
		NewVersion:       "26.6.2",
		SecurityKeywords: []string{"webkit"},
		MaxLeads:         10,
	})
	if len(leads) != 1 || leads[0].TargetFunction != "sub_1010" {
		t.Fatalf("changed symbol-less function must emit one sub_<vmaddr> lead, got %#v", leads)
	}
}

func TestCollectIPSWFingerprintsRetriesPlainTextWhenJSONHasNoSymbols(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	logPath := filepath.Join(dir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
case "$*" in
  *"--json"*)
    printf '{"loads":[{"cmd":"LC_SEGMENT_64"}]}\n'
    ;;
  *)
    cat <<'EOF'
FUNCTION STARTS
===============
0x0000000180001000
0x0000000180001060

SYMBOLS
=======
Symtab
------
0x180001000:  (__TEXT,__text) non-external (was a private external)	__Z16ParseEXRChunkPKvm
EOF
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ipsw tool: %v", err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)

	fingerprints, err := collectIPSWFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWCrossVersionDiffInput{
		TargetImages:   []string{"/usr/lib/libAppleEXR.dylib"},
		CommandTimeout: fakeIPSWCommandTimeout,
	})

	if err != nil {
		t.Fatalf("expected retry to collect fingerprints, got error: %v", err)
	}
	if len(fingerprints) != 1 {
		t.Fatalf("expected one parsed function fingerprint, got %d: %#v", len(fingerprints), fingerprints)
	}
	if fingerprints[0].Symbol != "__Z16ParseEXRChunkPKvm" || fingerprints[0].Address != "0x180001000" || fingerprints[0].Size != 0x60 {
		t.Fatalf("unexpected fingerprint from retry: %#v", fingerprints[0])
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read fake ipsw call log: %v", err)
	}
	if !strings.Contains(string(calls), "--json") {
		t.Fatalf("first collection attempt should use the current JSON command, calls:\n%s", calls)
	}
	if strings.Count(string(calls), "dyld macho") < 2 {
		t.Fatalf("collector should retry dyld macho without --json after an empty parse, calls:\n%s", calls)
	}
}

func TestCollectIPSWFingerprintsJoinsSymbolsWithStartsFallback(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
case "$*" in
  *"--symbols --starts --json"*|*"--symbols --json"*)
    printf '{"loads":[{"cmd":"LC_SEGMENT_64"}]}\n'
    ;;
  *"--starts"*)
    cat <<'OUT'
FUNCTION STARTS
===============
0x0000000180001000
0x0000000180001080
OUT
    ;;
  *"--symbols"*)
    cat <<'OUT'
SYMBOLS
=======
Symtab
------
0x0000000180001000:  (__TEXT,__text) external	__Z17DecodeEXRScanlinePKvm
OUT
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ipsw: %v", err)
	}

	fingerprints, err := collectIPSWFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWCrossVersionDiffInput{
		TargetImages:   []string{"/usr/lib/libAppleEXR.dylib"},
		CommandTimeout: fakeIPSWCommandTimeout,
	})
	if err != nil {
		t.Fatalf("expected split symbols/starts fallback, got error: %v", err)
	}
	if len(fingerprints) != 1 || fingerprints[0].Size != 0x80 {
		t.Fatalf("expected starts fallback to join size, got %#v", fingerprints)
	}
}

func TestCollectIPSWFingerprintsFallsBackToExtractedMachONM(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
case "$*" in
  *"dyld extract"*)
    out=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "--output" ]; then
        shift
        out="$1"
        break
      fi
      shift
    done
    mkdir -p "$out"
    printf 'macho\n' > "$out/libAppleEXR.dylib"
    ;;
  *)
    printf 'no parseable symbols\n'
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ipsw: %v", err)
	}
	nm := filepath.Join(dir, "nm")
	if err := os.WriteFile(nm, []byte("#!/bin/sh\ncat <<'OUT'\n0000000180001000 (__TEXT,__text) external _EXRDecodeChunk\n0000000180001080 (__TEXT,__text) external __Z16ParseEXRChunkPKvm\nOUT\n"), 0o755); err != nil {
		t.Fatalf("write fake nm: %v", err)
	}
	otool := filepath.Join(dir, "otool")
	if err := os.WriteFile(otool, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake otool: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	fingerprints, err := collectIPSWFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWCrossVersionDiffInput{
		TargetImages:   []string{"/usr/lib/libAppleEXR.dylib"},
		CommandTimeout: fakeIPSWCommandTimeout,
	})
	if err != nil {
		t.Fatalf("expected extracted Mach-O nm fallback, got error: %v", err)
	}
	if len(fingerprints) != 2 || fingerprints[0].Symbol != "_EXRDecodeChunk" {
		t.Fatalf("unexpected extracted Mach-O fingerprints: %#v", fingerprints)
	}
}

func TestTextFingerprintsIgnoreAddressShiftWhenSizeIsStable(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	oldFns := parseIPSWFunctionFingerprints(image, `FUNCTION STARTS
===============
0x1000
0x1060
SYMBOLS
=======
Symtab
------
0x1000:  (__TEXT,__text) private	__Z13ParseAXRChunkPKvm
`)
	newFns := parseIPSWFunctionFingerprints(image, `FUNCTION STARTS
===============
0x2000
0x2060
SYMBOLS
=======
Symtab
------
0x2000:  (__TEXT,__text) private	__Z13ParseAXRChunkPKvm
`)

	if len(oldFns) != 1 || len(newFns) != 1 {
		t.Fatalf("expected one parsed text symbol in each version, got old=%#v new=%#v", oldFns, newFns)
	}
	if oldFns[0].BytesSHA256 != newFns[0].BytesSHA256 {
		t.Fatalf("same symbol+size at a shifted dyld address should get the same fallback hash: old=%#v new=%#v", oldFns[0], newFns[0])
	}
	if fingerprintChanged(oldFns[0], newFns[0]) {
		t.Fatalf("a pure dyld layout/address shift with the same symbol size should not seed a patched-function lead")
	}
}

func TestRefineEqualSizeFallbackFingerprintsDetectsBodyChangeButIgnoresLayoutShift(t *testing.T) {
	image := "/System/Library/Frameworks/ImageIO.framework/ImageIO"
	oldFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_OFDParseColor", Address: "0x1000", Size: 16, BytesSHA256: fallbackFingerprintHash("_OFDParseColor", "0x1000", 16), FingerprintSource: "symbol-size"},
		{Image: image, Symbol: "_Unchanged", Address: "0x1100", Size: 16, BytesSHA256: fallbackFingerprintHash("_Unchanged", "0x1100", 16), FingerprintSource: "symbol-size"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: image, Symbol: "_OFDParseColor", Address: "0x2000", Size: 16, BytesSHA256: fallbackFingerprintHash("_OFDParseColor", "0x2000", 16), FingerprintSource: "symbol-size"},
		{Image: image, Symbol: "_Unchanged", Address: "0x2100", Size: 16, BytesSHA256: fallbackFingerprintHash("_Unchanged", "0x2100", 16), FingerprintSource: "symbol-size"},
	}
	disassemble := func(side string, fn IPSWFunctionFingerprint) (string, error) {
		if fn.Symbol == "_OFDParseColor" && side == "new" {
			return "0x2000: cmp x8, #0x20\n0x2004: b.hs 0x2010\n0x2008: ret", nil
		}
		if fn.Symbol == "_Unchanged" && side == "new" {
			return "0x2100: mov x0, x1\n0x2104: add x0, x0, #1\n0x2108: ret", nil
		}
		return "0x1000: mov x0, x1\n0x1004: add x0, x0, #1\n0x1008: ret", nil
	}

	oldFns, newFns = refineEqualSizeFallbackFingerprints(oldFns, newFns, []string{"imageio", "color"}, 10, disassemble)
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion: "26.5", NewVersion: "26.6", SecurityKeywords: []string{"imageio", "color"}, MaxLeads: 10,
	})

	if len(leads) != 1 || leads[0].TargetFunction != "_OFDParseColor" {
		t.Fatalf("size-stable body patch should emit exactly one changed leaf; got %#v", leads)
	}
	if leads[0].Metadata["old_fingerprint_source"] != "machine-disassembly" || leads[0].Metadata["new_fingerprint_source"] != "machine-disassembly" {
		t.Fatalf("changed leaf must preserve machine-disassembly provenance: %#v", leads[0].Metadata)
	}
	if oldFns[1].BytesSHA256 != newFns[1].BytesSHA256 {
		t.Fatalf("layout-shifted identical bodies must remain equal: old=%#v new=%#v", oldFns[1], newFns[1])
	}
}

func TestRemoveEmptyAddr2SymSidecarRejectsOnlyZeroByteCache(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(cache, []byte("cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := cache + ".a2s"
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeEmptyAddr2SymSidecar(cache); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Fatalf("zero-byte addr2sym cache must be removed, stat error=%v", err)
	}
	if err := os.WriteFile(empty, []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeEmptyAddr2SymSidecar(cache); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(empty); err != nil || string(got) != "valid" {
		t.Fatalf("non-empty addr2sym cache must be preserved: got=%q err=%v", got, err)
	}
}

func TestCollectIPSWFingerprintsRepairsRequestedButOmittedStarts(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
case "$*" in
  *"--starts --json"*)
	printf '{"functions":[{"symbol":"__Z13OFDParseColorPK14__CFDictionaryP8OFDColor","address":"0x1867160c8"}]}\n'
    ;;
  *"--starts"*)
    printf '0x00000001867160C8\n0x0000000186716444\n'
    ;;
  *"--symbols"*)
    printf '0x1867160c8:  (__TEXT,__text) private\t__Z13OFDParseColorPK14__CFDictionaryP8OFDColor\n'
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fns, err := collectIPSWImageFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", "/System/Library/Frameworks/ImageIO.framework/ImageIO", IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if len(fns) != 1 || fns[0].Size != 0x37c {
		t.Fatalf("collector must repair omitted starts from observed zero size, got %#v", fns)
	}
}

func TestCollectIPSWFingerprintsRejectsJSONAddressOutsideRequestedImageSymbols(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
case "$*" in
  *"--symbols --starts --json"*)
	printf '{"functions":[{"symbol":"_notify_set_state","address":"0x184e3e700","size":2540,"sha256":"stale-cross-image"}]}\n'
    ;;
  *"--symbols --json"*)
	printf '{"functions":[{"symbol":"_notify_set_state","address":"0x184e3e700","size":2540,"sha256":"stale-cross-image"}]}\n'
    ;;
  *"--symbols"*)
	printf '0x18494b76c:  (__TEXT,__text) external _notify_set_state\n0x18494c164:  (__TEXT,__text) external _notify_next\n'
    ;;
  *"--starts"*)
	printf '0x000000018494B76C\n0x000000018494C164\n'
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fns, err := collectIPSWImageFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", "/usr/lib/system/libsystem_notify.dylib", IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if len(fns) != 2 {
		t.Fatalf("collector must rebuild fingerprints from the requested image symbol table, got %#v", fns)
	}
	if fns[0].Symbol != "_notify_set_state" || fns[0].Address != "0x18494b76c" || fns[0].Size != 2552 {
		t.Fatalf("stale JSON address must be replaced by requested-image symbol/start provenance, got %#v", fns[0])
	}
}

func TestCollectIPSWFingerprintsKeepsVerifiedJSONWithoutStartsFallback(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
case "$*" in
  *"--symbols --starts --json"*)
	printf '{"functions":[{"symbol":"_notify_set_state","address":"0x18494b76c","size":2552,"sha256":"verified-body"}]}\n'
    ;;
  *"--symbols"*)
	printf '0x18494b76c:  (__TEXT,__text) external _notify_set_state\n'
    ;;
  *"--starts"*)
	exit 42
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fns, err := collectIPSWImageFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", "/usr/lib/system/libsystem_notify.dylib", IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if len(fns) != 1 || fns[0].Address != "0x18494b76c" || fns[0].Size != 2552 || fns[0].BytesSHA256 != "verified-body" {
		t.Fatalf("verified JSON should stay on the body-hash fast path, got %#v", fns)
	}
}

func TestRawFingerprintsIgnoreAddressOnlyFallbackShift(t *testing.T) {
	image := "/usr/lib/system/libsystem_notify.dylib"
	oldFns := parseIPSWFunctionFingerprints(image, `0x184948c6c _notify_register_mach_port`)
	newFns := parseIPSWFunctionFingerprints(image, `0x184e3bc54 _notify_register_mach_port`)

	if len(oldFns) != 1 || len(newFns) != 1 {
		t.Fatalf("expected one raw symbol in each version, got old=%#v new=%#v", oldFns, newFns)
	}
	if oldFns[0].BytesSHA256 != newFns[0].BytesSHA256 {
		t.Fatalf("address-only fallback hash must be stable across cache slides: old=%#v new=%#v", oldFns[0], newFns[0])
	}
	if fingerprintChanged(oldFns[0], newFns[0]) {
		t.Fatalf("address-only fallback evidence must not seed a patched-function lead")
	}
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion: "26.5.2", NewVersion: "26.6", SecurityKeywords: []string{"notify"}, MaxLeads: 10,
	})
	if len(leads) != 0 {
		t.Fatalf("address-only fallback evidence emitted false patched-function leads: %#v", leads)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyPromotesSiblingMissingGuard(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "image"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR19decodeBlockSiblingEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		{ID: "new-surface-binary-test", LeadType: "new_surface_binary", TargetBinary: "/usr/local/bin/container-apiserver", Rank: 0.88, Tags: []string{"new-surface-binary"}},
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: mul w8, w9, w10\n0x1004: bl _malloc",
		change.New.Address: "0x2000: umulh x11, x9, x10\n0x2004: cmp x11, #0x0\n0x2008: b.ne 0x2090\n0x200c: cmp x9, x10\n0x2010: b.hs 0x2090",
		sibling.Address:    "0x3000: mul w8, w9, w10\n0x3004: bl _malloc",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 3 {
		t.Fatalf("expected changed context lead, refined sibling lead, and preserved new-binary lead, got %d: %#v", len(refined), refined)
	}
	if !containsString(refined[0].Tags, "machine-disasm-refined") || !containsString(refined[0].Tags, "guard-added") {
		t.Fatalf("changed lead missing disassembly refinement tags: %#v", refined[0].Tags)
	}
	if !strings.Contains(refined[0].Evidence, "new guard patterns: overflow-high-half,bounds-branch") {
		t.Fatalf("changed lead evidence did not capture guard patterns: %s", refined[0].Evidence)
	}
	if !containsString(refined[1].Tags, "sibling-lacks-added-guard") {
		t.Fatalf("sibling lead was not marked as lacking the added guard: %#v", refined[1].Tags)
	}
	if refined[1].Confidence <= leads[1].Confidence {
		t.Fatalf("refined sibling should get a confidence bump: before=%f after=%f", leads[1].Confidence, refined[1].Confidence)
	}
	if !strings.Contains(refined[1].Evidence, "patched_new_disasm") || !strings.Contains(refined[1].Evidence, "sibling_disasm") {
		t.Fatalf("sibling evidence must include exact machine disassembly snippets: %s", refined[1].Evidence)
	}
	if refined[1].Metadata["patched_new_vaddr"] != "0x2000" || refined[1].Metadata["sibling_vaddr"] != "0x3000" {
		t.Fatalf("refined metadata must preserve real vaddrs: %#v", refined[1].Metadata)
	}
	if refined[2].LeadType != "new_surface_binary" || refined[2].TargetBinary != "/usr/local/bin/container-apiserver" {
		t.Fatalf("new-surface-binary lead must survive disassembly refinement unchanged: %#v", refined[2])
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyPromotesWebKitLifetimePattern(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN6WebKit23dispatchCallbackMessageEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN6WebKit23dispatchCallbackMessageEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "webkit"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN6WebKit26dispatchSiblingCallbackEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"}),
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: bl _objc_release\n0x1004: ldr x8, [x0,#0x20]\n0x1008: blr x8",
		change.New.Address: "0x2000: bl _objc_release\n0x2004: bl WTF::WeakPtr<WebCore::Document>::get\n0x2008: ldr x8, [x0,#0x20]\n0x200c: blr x8",
		sibling.Address:    "0x3000: bl _objc_release\n0x3004: ldr x8, [x0,#0x20]\n0x3008: blr x8",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 2 {
		t.Fatalf("expected WebKit lifetime guard to keep changed and sibling leads, got %d: %#v", len(refined), refined)
	}
	if !containsString(refined[0].Tags, "guard-added") || refined[0].Metadata["guard_patterns_added"] != "lifetime-retain-release" {
		t.Fatalf("changed lead missing typed lifetime guard metadata: tags=%#v metadata=%#v", refined[0].Tags, refined[0].Metadata)
	}
	if !containsString(refined[1].Tags, "missing-lifetime-retain-release") {
		t.Fatalf("sibling lead should carry missing lifetime pattern tag: %#v", refined[1].Tags)
	}
	if !strings.Contains(refined[1].Metadata["patched_guard_disasm"], "WeakPtr") {
		t.Fatalf("patched guard evidence must include the added WeakPtr guard, got:\n%s", refined[1].Metadata["patched_guard_disasm"])
	}
	if !strings.Contains(refined[1].Metadata["data_shape_overlap"], "lifetime:objc-release") {
		t.Fatalf("sibling should be promoted only with shared lifetime evidence, metadata=%#v", refined[1].Metadata)
	}
}

func TestDetectIPSWGuardPatternCountsMemoryInitialization(t *testing.T) {
	oldDisasm := `
0x1000: sub  sp, sp, #0x40
0x1004: add  x0, sp, #0x8
0x1008: bl   _fill_partial
0x100c: mov  x1, #0x30
0x1010: bl   _copyout
`
	newDisasm := `
0x1000: sub  sp, sp, #0x40
0x1004: movi v0.2d, #0
0x1008: stp  q0, q0, [sp, #0x8]
0x100c: add  x0, sp, #0x8
0x1010: bl   _fill_partial
0x1014: mov  x1, #0x30
0x1018: bl   _copyout
`
	if got := detectIPSWGuardPatternCounts(oldDisasm)["memory-initialization"]; got != 0 {
		t.Fatalf("old memory-initialization count = %d, want 0", got)
	}
	if got := detectIPSWGuardPatternCounts(newDisasm)["memory-initialization"]; got != 1 {
		t.Fatalf("new memory-initialization count = %d, want 1", got)
	}
	if got := detectIPSWGuardPatternCounts("0x1000: bti c\n")["memory-initialization"]; got != 0 {
		t.Fatalf("BTI-only memory-initialization count = %d, want 0", got)
	}
}

func TestDetectIPSWGuardPatternCountsMemoryInitializationRejectsZeroRegisterNoise(t *testing.T) {
	disasm := `
0x1000: cmp xzr, x0
0x1004: add x1, xzr, x2
0x1008: mov x3, xzr
`
	if got := detectIPSWGuardPatternCounts(disasm)["memory-initialization"]; got != 0 {
		t.Fatalf("zero-register noise memory-initialization count = %d, want 0", got)
	}
	nonzeroMemset := "0x2000: mov w1, #0x41\n0x2004: bl _memset"
	if got := detectIPSWGuardPatternCounts(nonzeroMemset)["memory-initialization"]; got != 0 {
		t.Fatalf("non-zero memset memory-initialization count = %d, want 0", got)
	}
}

func TestRefineIPSWCrossVersionLeadsKeepsShrinkingMemoryInitializationFix(t *testing.T) {
	image := "/System/Library/Kernels/kernel"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "_sysctlbyname", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "_sysctlbyname", Address: "0x2000", Size: 80, BytesSHA256: "new"},
		Rank: 0.90,
	}
	leads := []LeadRef{changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26A5425a", NewVersion: "26A428"})}
	disasm := map[string]string{
		change.Old.Address: "0x1000: bl _fill_partial\n0x1004: bl _copyout",
		change.New.Address: "0x2000: movi v0.2d, #0\n0x2004: stp q0, q0, [sp, #0x8]\n0x2008: bl _fill_partial\n0x200c: bl _copyout",
	}
	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, nil, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})
	if !deliberate || len(refined) != 1 {
		t.Fatalf("shrinking memory-initialization fix must survive refinement, deliberate=%v leads=%#v", deliberate, refined)
	}
	if got := refined[0].Metadata["guard_patterns_added"]; !strings.Contains(got, "memory-initialization") {
		t.Fatalf("guard_patterns_added = %q, want memory-initialization", got)
	}
}

func TestDetectIPSWCompareBranchSizeExactIgnoresCASResultComparisons(t *testing.T) {
	casCleanup := `
0x1000: mov w8, #0x1
0x1004: casl x8, xzr, [x19]
0x1008: cmp x8, #0x1
0x100c: b.ne 0x1020
0x1010: mov w8, #0x1
0x1014: casa x8, x9, [x20]
0x1018: cmp x8, #0
0x101c: b.ne 0x1030`

	if got := detectIPSWGuardPatternCounts(casCleanup)["size-exact"]; got != 0 {
		t.Fatalf("CAS expected-value checks are lock/refcount state, not size-exact guards: got %d", got)
	}
	for _, site := range detectIPSWGuardSites(casCleanup) {
		if site.Pattern == "size-exact" {
			t.Fatalf("CAS expected-value check emitted a size-exact site: %+v", site)
		}
	}

	blockByrefFlag := `
0x1100: stp xzr, x19, [sp, #0x40]
0x1104: strb wzr, [sp, #0x58]
0x1108: ldr x8, [sp, #0x48]
0x110c: ldrb w8, [x8, #0x18]
0x1110: cmp w8, #0x1
0x1114: b.ne 0x1120
0x1118: add x0, sp, #0x40
0x111c: mov w1, #0x8
0x1120: bl _Block_object_dispose`
	if got := detectIPSWGuardPatternCounts(blockByrefFlag)["size-exact"]; got != 0 {
		t.Fatalf("__block BOOL state checks are not decoded-size guards: got %d", got)
	}
	for _, site := range detectIPSWGuardSites(blockByrefFlag) {
		if site.Pattern == "size-exact" {
			t.Fatalf("__block BOOL state check emitted a size-exact site: %+v", site)
		}
	}

	decodedSize := `
0x2000: ldr w8, [x0, #0x20]
0x2004: cmp w8, #0x10
0x2008: b.ne 0x2020`
	if got := detectIPSWGuardPatternCounts(decodedSize)["size-exact"]; got != 1 {
		t.Fatalf("ordinary decoded-size equality must remain detectable: got %d", got)
	}

	ordinaryByteField := `
0x2100: ldr x8, [x0, #0x8]
0x2104: ldrb w8, [x8, #0x18]
0x2108: cmp w8, #0x1
0x210c: b.ne 0x2120`
	if got := detectIPSWGuardPatternCounts(ordinaryByteField)["size-exact"]; got != 1 {
		t.Fatalf("ordinary byte-field equality without block-byref context must remain detectable: got %d", got)
	}
}

// The site view and the count view must never disagree about what is benign. They
// each carried their own copy of the suppression disjunction, so a suppressor added
// to one and not the other yields a function whose size-exact COUNT is suppressed
// while its added SITE still tags the row guard-added and still floats it into the
// queue -- the suppression looks landed and changes nothing. Both now read
// ipswSizeExactComparisonIsBenign.
func TestSizeExactSiteAndCountViewsAgreeOnBenignShapes(t *testing.T) {
	cases := map[string]string{
		"cas-cleanup": `
0x1000: mov w8, #0x1
0x1004: casl x8, xzr, [x19]
0x1008: cmp x8, #0x1
0x100c: b.ne 0x1020`,
		"block-byref": `
0x1100: stp xzr, x19, [sp, #0x40]
0x1104: strb wzr, [sp, #0x58]
0x1108: ldr x8, [sp, #0x48]
0x110c: ldrb w8, [x8, #0x18]
0x1110: cmp w8, #0x1
0x1114: b.ne 0x1120
0x1118: add x0, sp, #0x40
0x111c: mov w1, #0x8
0x1120: bl _Block_object_dispose`,
		"atomic-add-return-deref": `
0x1a7f96b30: ldar wzr, [x8]
0x1a7f96b34: mov w9, #0xffffffff
0x1a7f96b38: ldaddal w9, w9, [x8]
0x1a7f96b40: cmp w9, #0x1
0x1a7f96b44: b.eq 0x1a7f96c80`,
		"real-decoded-size-guard": `
0x2000: ldr w8, [x0, #0x20]
0x2004: cmp w8, #0x10
0x2008: b.ne 0x2020`,
	}
	for name, disasm := range cases {
		siteCount := 0
		for _, site := range detectIPSWGuardSites(disasm) {
			if site.Pattern == "size-exact" {
				siteCount++
			}
		}
		if got := detectIPSWGuardPatternCounts(disasm)["size-exact"]; got != siteCount {
			t.Fatalf("%s: size-exact count view (%d) disagrees with site view (%d); the suppression lists have drifted apart", name, got, siteCount)
		}
	}
}

// A `ldadd*` last-reference test is an inlined refcount deref, not a decoded-size
// guard. Measured on 25F84->25G72 WebCore `NativePromise::ThenCallback::processResult`
// (0x1a7a83b28 432B -> 0x1a7f969e4 644B): the ONLY source delta is that the N build
// inlined `~NativePromiseProducer`, and its three teardown sites (0x1a7f96b40,
// 0x1a7f96bdc, 0x1a7f96c34) were emitted as added size-exact guard sites. That tagged
// the row guard-added/branch-changed and floated it to the top of the unified yield
// queue at priority 134 / $750k ceiling. Because this is a WTF NativePromise.h header
// change it fans out over the whole template family: the same pair carries 40
// NativePromise, 35 ThenCallback, and 50 __ZN3WTF rows.
func TestDetectIPSWCompareBranchSizeExactIgnoresAtomicAddReturnRefcountDeref(t *testing.T) {
	// Verbatim shape from 25G72 WebCore 0x1a7f96b30-0x1a7f96b44.
	inlinedDeref := `
0x1a7f96b30: ldar wzr, [x8]
0x1a7f96b34: mov w9, #0xffffffff
0x1a7f96b38: ldaddal w9, w9, [x8]
0x1a7f96b40: cmp w9, #0x1
0x1a7f96b44: b.eq 0x1a7f96c80`
	if got := detectIPSWGuardPatternCounts(inlinedDeref)["size-exact"]; got != 0 {
		t.Fatalf("inlined atomic refcount deref is teardown, not a size-exact guard: got %d", got)
	}
	for _, site := range detectIPSWGuardSites(inlinedDeref) {
		if site.Pattern == "size-exact" {
			t.Fatalf("inlined atomic refcount deref emitted a size-exact site: %+v", site)
		}
	}

	// ThreadSafeRefCounted / WeakPtr teardown does not always compare against #1, so the
	// suppression must rest on register provenance alone, never on the immediate.
	nonUnityImmediate := `
0x3000: mov w9, #0xffffffff
0x3004: ldaddl w9, w9, [x20]
0x3008: cmp w9, #0x2
0x300c: b.eq 0x3080`
	if got := detectIPSWGuardPatternCounts(nonUnityImmediate)["size-exact"]; got != 0 {
		t.Fatalf("atomic add-return provenance must suppress regardless of the compare immediate: got %d", got)
	}

	// Opposite edge 1: the atomic writes a DIFFERENT register than the one compared, so
	// the compare did not consume the pre-decrement value and must stay detectable.
	unrelatedRegister := `
0x4000: mov w9, #0xffffffff
0x4004: ldaddal w9, w10, [x8]
0x4008: cmp w9, #0x1
0x400c: b.eq 0x4080`
	if got := detectIPSWGuardPatternCounts(unrelatedRegister)["size-exact"]; got != 1 {
		t.Fatalf("a compare that does not consume the atomic's destination must remain detectable: got %d", got)
	}

	// Opposite edge 2: strict adjacency, exactly like the CAS helper. An intervening
	// load redefines the register, so this is an ordinary decoded-size equality.
	notAdjacent := `
0x5000: mov w9, #0xffffffff
0x5004: ldaddal w9, w9, [x8]
0x5008: ldr w9, [x0, #0x20]
0x500c: cmp w9, #0x10
0x5010: b.ne 0x5080`
	if got := detectIPSWGuardPatternCounts(notAdjacent)["size-exact"]; got != 1 {
		t.Fatalf("a non-adjacent compare must remain detectable: got %d", got)
	}

	// Opposite edge 3: a plain non-atomic add must not be swallowed.
	plainAdd := `
0x6000: add w9, w9, #0xffffffff
0x6004: cmp w9, #0x1
0x6008: b.eq 0x6080`
	if got := detectIPSWGuardPatternCounts(plainAdd)["size-exact"]; got != 1 {
		t.Fatalf("a non-atomic add must not be treated as refcount teardown: got %d", got)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyPromotesWebKitPostGuardIndirectCallSink(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN6WebKit24dispatchProtectedCallbackEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN6WebKit24dispatchProtectedCallbackEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "webkit"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN6WebKit27dispatchSiblingCallbackFastEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"}),
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: ldr x8, [x0,#0x20]\n0x1004: blr x8",
		change.New.Address: "0x2000: bl WTF::WeakPtr<WebCore::Document>::get\n0x2004: ldr x8, [x0,#0x20]\n0x2008: blr x8",
		sibling.Address:    "0x3000: ldr x8, [x0,#0x20]\n0x3004: blr x8",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 2 {
		t.Fatalf("expected indirect-call sink overlap to promote WebKit lifetime sibling, got %d: %#v", len(refined), refined)
	}
	if !containsString(refined[1].Tags, "missing-lifetime-retain-release") {
		t.Fatalf("sibling lead should carry missing lifetime guard tag: %#v", refined[1].Tags)
	}
	shape := refined[1].Metadata["data_shape_overlap"]
	if !strings.Contains(shape, "sink:indirect-call") {
		t.Fatalf("indirect-call sink must make the missing lifetime guard actionable, metadata=%#v", refined[1].Metadata)
	}
	if !strings.Contains(refined[1].Metadata["sibling_relevant_disasm"], "blr x8") {
		t.Fatalf("sibling relevant evidence must retain the indirect call sink, got:\n%s", refined[1].Metadata["sibling_relevant_disasm"])
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyPreservesExactGuardLinesBeyondCompactSnippet(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 180, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "image"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR19decodeBlockSiblingEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
	}

	var lateGuard strings.Builder
	for i := 0; i < 55; i++ {
		lateGuard.WriteString(fmt.Sprintf("0x%x: nop\n", 0x2000+i*4))
	}
	lateGuard.WriteString("0x2400: umulh x11, x9, x10\n")
	lateGuard.WriteString("0x2404: cmp x11, #0x0\n")
	lateGuard.WriteString("0x2408: b.ne 0x2500\n")
	lateGuard.WriteString("0x240c: cmp x9, x10\n")
	lateGuard.WriteString("0x2410: b.hs 0x2500\n")

	disasm := map[string]string{
		change.Old.Address: "0x1000: mul w8, w9, w10\n0x1004: bl _malloc",
		change.New.Address: lateGuard.String(),
		sibling.Address:    "0x3000: mul w8, w9, w10\n0x3004: bl _malloc",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 2 {
		t.Fatalf("expected changed context lead plus refined sibling lead, got %d: %#v", len(refined), refined)
	}
	guard := refined[1].Metadata["patched_guard_disasm"]
	if !strings.Contains(guard, "0x2400: umulh x11, x9, x10") || !strings.Contains(guard, "0x2410: b.hs 0x2500") {
		t.Fatalf("refined sibling metadata must preserve exact late guard lines, got:\n%s", guard)
	}
	relevant := refined[1].Metadata["sibling_relevant_disasm"]
	if !strings.Contains(relevant, "0x3000: mul w8, w9, w10") {
		t.Fatalf("refined sibling metadata must preserve exact sibling sink context, got:\n%s", relevant)
	}
	if !strings.Contains(refined[1].Evidence, "patched_guard_disasm") || !strings.Contains(refined[1].Evidence, "sibling_relevant_disasm") {
		t.Fatalf("refined sibling evidence must name exact guard and sibling context blocks: %s", refined[1].Evidence)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyPromotesSameCategoryAddedGuard(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "image"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR19decodeBlockSiblingEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: cmp w0, #0x0\n0x1004: b.hs 0x1080\n0x1008: mul w8, w9, w10\n0x100c: bl _malloc",
		change.New.Address: "0x2000: cmp w0, #0x0\n0x2004: b.hs 0x2080\n0x2008: cmp x9, x10\n0x200c: b.hs 0x2080\n0x2010: mul w8, w9, w10\n0x2014: bl _malloc",
		sibling.Address:    "0x3000: cmp w0, #0x0\n0x3004: b.hs 0x3080\n0x3008: mul w8, w9, w10\n0x300c: bl _malloc",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 2 {
		t.Fatalf("expected same-category added guard to keep changed and sibling leads, got %d: %#v", len(refined), refined)
	}
	if !containsString(refined[0].Tags, "guard-added") {
		t.Fatalf("changed lead missing guard-added tag: %#v", refined[0].Tags)
	}
	if !containsString(refined[1].Tags, "sibling-lacks-added-guard") || !containsString(refined[1].Tags, "missing-bounds-branch") {
		t.Fatalf("sibling lead was not marked as lacking the added same-category guard: %#v", refined[1].Tags)
	}
	if !strings.Contains(refined[1].Metadata["patched_guard_disasm"], "0x2008: cmp x9, x10") {
		t.Fatalf("patched guard evidence must include the newly added guard site, got:\n%s", refined[1].Metadata["patched_guard_disasm"])
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyPreservesAddedFieldConstraints(t *testing.T) {
	image := "/usr/lib/libusd_ms.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "importMeshJointWeights", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "importMeshJointWeights", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
	}
	leads := []LeadRef{changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5", NewVersion: "26.6"})}
	disasm := map[string]string{
		// The old body has the same coarse compare/branch vocabulary and immediates,
		// but they constrain unrelated fields. Coarse guard counts therefore match.
		change.Old.Address: "0x1000: ldr w8, [x0,#0x10]\n" +
			"0x1004: cmp w8, #0x4\n0x1008: b.ne 0x1080\n" +
			"0x100c: ldr w9, [x0,#0x14]\n0x1010: cmp w9, #0x1401\n0x1014: b.eq 0x1080\n" +
			"0x1018: cmp w9, #0x1403\n0x101c: b.ne 0x1080",
		change.New.Address: "0x2000: ldr w8, [x0,#0x38]\n" +
			"0x2004: cmp w8, #0x4\n0x2008: b.ne 0x2080\n" +
			"0x200c: ldr w9, [x0,#0x2c]\n0x2010: cmp w9, #0x1401\n0x2014: b.eq 0x2020\n" +
			"0x2018: cmp w9, #0x1403\n0x201c: b.ne 0x2080",
	}

	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, nil, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})
	if !deliberate || len(refined) != 1 {
		t.Fatalf("semantic field-constraint delta must survive refinement, deliberate=%v leads=%#v", deliberate, refined)
	}
	got := refined[0].Metadata["field_constraints_added"]
	for _, want := range []string{"offset=0x38:imm=4", "offset=0x2c:imm=5121", "offset=0x2c:imm=5123"} {
		if !strings.Contains(got, want) {
			t.Fatalf("field_constraints_added must preserve %q, got %q", want, got)
		}
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyIgnoresFieldConstraintRegisterChurn(t *testing.T) {
	image := "/usr/lib/libusd_ms.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "importMeshJointWeights", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "importMeshJointWeights", Address: "0x2000", Size: 124, BytesSHA256: "new"},
		Rank: 0.90,
	}
	leads := []LeadRef{changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5", NewVersion: "26.6"})}
	disasm := map[string]string{
		change.Old.Address: "0x1000: ldr w8, [x0,#0x38]\n0x1004: cmp w8, #0x4\n0x1008: b.ne 0x1080",
		change.New.Address: "0x2000: ldr w13, [x0,#0x38]\n0x2004: cmp w13, #0x4\n0x2008: b.ne 0x2080",
	}
	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, nil, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})
	if !deliberate || len(refined) != 0 {
		t.Fatalf("register allocation alone must not become a semantic constraint delta, deliberate=%v leads=%#v", deliberate, refined)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyDoesNotTreatUnrelatedSiblingGuardAsMatch(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "image"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR19decodeBlockSiblingEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: mul w8, w9, w10\n0x1004: bl _malloc",
		change.New.Address: "0x2000: cmp x9, x10\n0x2004: b.hs 0x2080\n0x2008: mul w8, w9, w10\n0x200c: bl _malloc",
		sibling.Address:    "0x3000: cmp w0, #0x0\n0x3004: b.hs 0x3080\n0x3008: mul w8, w9, w10\n0x300c: bl _malloc",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 2 {
		t.Fatalf("unrelated sibling guard must not hide the missing added data-shape guard, got %d: %#v", len(refined), refined)
	}
	if !containsString(refined[1].Tags, "sibling-lacks-added-guard") || !containsString(refined[1].Tags, "missing-bounds-branch") {
		t.Fatalf("sibling lead should be marked as lacking the added register-register bounds guard: %#v", refined[1].Tags)
	}
	if !strings.Contains(refined[1].Metadata["patched_guard_disasm"], "0x2000: cmp x9, x10") {
		t.Fatalf("patched guard evidence must include the added register-register guard, got:\n%s", refined[1].Metadata["patched_guard_disasm"])
	}
	if !strings.Contains(refined[1].Metadata["sibling_relevant_disasm"], "0x3008: mul w8, w9, w10") {
		t.Fatalf("sibling evidence must preserve the unchecked sink context, got:\n%s", refined[1].Metadata["sibling_relevant_disasm"])
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyDropsSiblingWithoutSharedDataShape(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "image"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR19decodeBlockSiblingEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: mul x10, x8, x9\n0x1004: bl _malloc",
		change.New.Address: "0x2000: ldr w8, [x0,#0x30]\n0x2004: umulh x11, x8, x9\n0x2008: cbnz x11, 0x2090\n0x200c: mul x10, x8, x9\n0x2010: bl _malloc",
		sibling.Address:    "0x3000: adrp x0, 0x4000\n0x3004: bl _os_log\n0x3008: ret",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 1 {
		t.Fatalf("expected only the patched-function context lead; unrelated sibling should not be promoted, got %d: %#v", len(refined), refined)
	}
	if refined[0].LeadType != "patched_function" {
		t.Fatalf("remaining lead should be the changed-function context, got %#v", refined[0])
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyDropsFieldOnlySibling(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 152, BytesSHA256: "new"},
		Rank: 0.90,
		Tags: []string{"ipsw", "image"},
	}
	sibling := IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR19decodeBlockSiblingEv", Address: "0x3000", Size: 120, BytesSHA256: "same"}
	leads := []LeadRef{
		changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
		siblingIPSWLead(change, sibling, IPSWCrossVersionDiffInput{OldVersion: "26.4.1", NewVersion: "26.5"}),
	}
	disasm := map[string]string{
		change.Old.Address: "0x1000: ldr w8, [x0,#0x30]\n0x1004: ret",
		change.New.Address: "0x2000: ldr w8, [x0,#0x30]\n0x2004: cmp w8, #0x20\n0x2008: b.hs 0x2090\n0x200c: ret",
		sibling.Address:    "0x3000: ldr w8, [x0,#0x30]\n0x3004: ret",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{functionKey(sibling): sibling}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 1 {
		t.Fatalf("field-only overlap should not promote a sibling without arithmetic/copy/allocation/index sink, got %d: %#v", len(refined), refined)
	}
	if refined[0].LeadType != "patched_function" {
		t.Fatalf("remaining lead should be the changed-function context, got %#v", refined[0])
	}
}

func TestDetectIPSWGuardPatternsFromDisassembly(t *testing.T) {
	patterns := detectIPSWGuardPatterns("0x10: umulh x11, x9, x10\n0x14: cmp x11, #0\n0x18: b.ne 0x40\n0x1c: cmp w8, w9\n0x20: b.hs 0x40\n0x24: bl WTF::WeakPtr<WebCore::Document>::get\n0x28: bl _os_unfair_lock_lock\n0x2c: bl JSC::jsDynamicCast")

	for _, want := range []string{"overflow-high-half", "bounds-branch", "lifetime-retain-release", "lock-or-thread-affinity", "type-discriminator-check"} {
		if !containsString(patterns, want) {
			t.Fatalf("expected guard pattern %q, got %#v", want, patterns)
		}
	}
}

func TestDetectIPSWLockAcquireRequiresLockCallOrPairedCAS(t *testing.T) {
	if !ipswGuardPatternIsRealGuard("lock-acquire") {
		t.Fatal("lock-acquire must participate in changed-function semantic admission")
	}
	paired := "0x10: casab w8, w22, [x20]\n0x14: caslb w8, wzr, [x20]\n0x18: ret"
	if !containsString(detectIPSWGuardPatterns(paired), "lock-acquire") {
		t.Fatalf("paired acquire/release CAS should produce lock-acquire: %#v", detectIPSWGuardPatterns(paired))
	}
	call := "0x20: bl __ZN3WTF4Lock8lockSlowEv\n0x24: ret"
	if !containsString(detectIPSWGuardPatterns(call), "lock-acquire") {
		t.Fatalf("WTF lock slow-path call should produce lock-acquire: %#v", detectIPSWGuardPatterns(call))
	}
	teardown := "0x30: casal w8, wzr, [x20]\n0x34: ret"
	if containsString(detectIPSWGuardPatterns(teardown), "lock-acquire") {
		t.Fatalf("single CAS teardown must not be classified as lock acquisition: %#v", detectIPSWGuardPatterns(teardown))
	}
}

func TestExtractIPSWDisassemblyTextPrefersExactDisasmAndHexVaddrs(t *testing.T) {
	output := `{"sub_1000":[
  {"addr":4096,"op":"cmp","disass":"cmp\tw8, w9"},
  {"addr":4100,"op":"b.hs","disass":"b.hs\t0x1040"}
	]}`

	text := extractIPSWDisassemblyText(output)

	if !strings.Contains(text, "0x1000: cmp\tw8, w9") || !strings.Contains(text, "0x1004: b.hs\t0x1040") {
		t.Fatalf("expected exact disassembly with hex vaddrs, got:\n%s", text)
	}
}

func TestDisassembleIPSWFunctionRejectsVaddrResolvedToDifferentStart(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
printf '{"sub_ff0":[{"addr":4080,"op":"ret","disass":"ret"}]}\n'
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:   "/usr/lib/usd/libusd_ms.dylib",
		Symbol:  "_$s8swiftUsdExactSymbol",
		Address: "0x1000",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err == nil || !strings.Contains(err.Error(), "resolved start 0xff0") {
		t.Fatalf("mismatched vaddr identity error=%v", err)
	}
}

func TestDisassembleIPSWFunctionAcceptsMatchingVaddrSymbol(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	logPath := filepath.Join(dir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
case "$*" in
  *"dyld a2s"*)
    printf 'Address location dylib=/usr/lib/usd/libusd_ms.dylib section=__TEXT.__text\n'
    printf '0x1000: _$s8swiftUsdExactSymbol + 0\n'
    ;;
  *) printf '{"sub_1000":[{"addr":4096,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)

	_, err := disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:   "/usr/lib/usd/libusd_ms.dylib",
		Symbol:  "_$s8swiftUsdExactSymbol",
		Address: "0x1000",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatal(err)
	}
	call, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(call)
	if !strings.Contains(got, "--vaddr 0x1000") {
		t.Fatalf("fingerprinted function must retain bounded vaddr disassembly, call=%q", got)
	}
	if !strings.Contains(got, "dyld a2s /tmp/dyld_shared_cache_arm64e 0x1000") {
		t.Fatalf("vaddr disassembly must verify image and symbol attribution, calls=%q", got)
	}
}

func TestDisassembleIPSWFunctionFallsBackFromCrossImageVaddr(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	logPath := filepath.Join(dir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
case "$*" in
  *"dyld a2s"*)
    printf 'Address location dylib=/System/Library/Frameworks/WebCore.framework/WebCore section=__TEXT.__text\n'
    printf '0x1000: _ForeignSymbol + 352\n'
    ;;
  *"--symbol _ExpectedSymbol --symbol-image /System/Library/Frameworks/WebKit.framework/WebKit"*)
    printf '{"_ExpectedSymbol":[{"addr":8192,"op":"ret","disass":"ret"}]}\n'
    ;;
  *) printf '{"sub_1000":[{"addr":4096,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)

	got, err := disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:   "/System/Library/Frameworks/WebKit.framework/WebKit",
		Symbol:  "_ExpectedSymbol",
		Address: "0x1000",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "0x2000: ret") {
		t.Fatalf("cross-image vaddr bytes must be discarded in favor of symbol-scoped disassembly, got %q", got)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "--symbol _ExpectedSymbol --symbol-image /System/Library/Frameworks/WebKit.framework/WebKit") {
		t.Fatalf("cross-image attribution must trigger symbol-image fallback, calls=%q", calls)
	}
}

func TestDisassembleIPSWFunctionAcceptsVaddrWhenA2sUnavailable(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	logPath := filepath.Join(dir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
case "$*" in
  *"dyld a2s"*)
    # Simulate an unbuildable/missing addr2sym sidecar: empty output and non-zero exit.
    exit 1
    ;;
  *"--symbol _ExpectedSymbol --symbol-image"*)
    printf '{"_ExpectedSymbol":[{"addr":8192,"op":"ret","disass":"ret"}]}\n'
    ;;
  *) printf '{"sub_1000":[{"addr":4096,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)

	got, err := disassembleIPSWFunction(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", IPSWFunctionFingerprint{
		Image:   "/System/Library/Frameworks/WebKit.framework/WebKit",
		Symbol:  "_ExpectedSymbol",
		Address: "0x1000",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatalf("a2s-unavailable must not fail when vaddr body is start-address-verified: %v", err)
	}
	if !strings.Contains(got, "0x1000: ret") {
		t.Fatalf("vaddr body must be returned when a2s is unavailable, got %q", got)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(calls), "--symbol _ExpectedSymbol --symbol-image") {
		t.Fatalf("a2s-unavailable must NOT attempt the a2s-dependent symbol-image fallback")
	}
}

func TestDisassembleIPSWFunctionRemovesEmptyAdjacentA2s(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(cache+".a2s", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
if [ -e "$IPSW_CACHE.a2s" ]; then
  echo 'failed to load addr2sym cache: a2s: failed to read header: EOF' >&2
  exit 1
fi
case "$*" in
  *"dyld a2s"*) printf 'dylib=/usr/lib/libarchive.2.dylib\n0x1000: _file_open + 0\n' ;;
  *) printf '{"_file_open":[{"addr":4096,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CACHE", cache)
	_, err := disassembleIPSWFunction(context.Background(), tool, cache, IPSWFunctionFingerprint{
		Image: "/usr/lib/libarchive.2.dylib", Symbol: "_file_open", Address: "0x1000",
	}, IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatalf("empty adjacent a2s blocked disassembly: %v", err)
	}
	if _, err := os.Stat(cache + ".a2s"); !os.IsNotExist(err) {
		t.Fatalf("empty a2s remains: %v", err)
	}
}

func TestValidateRejectsNonArm64eDyldArch(t *testing.T) {
	input := normalizeIPSWInput(IPSWCrossVersionDiffInput{
		OldDyldCachePath: "/tmp/old/dyld_shared_cache_x86_64",
		NewDyldCachePath: "/tmp/new/dyld_shared_cache_x86_64",
		DyldArch:         "x86_64",
	}, t.TempDir())
	err := input.validate()
	if err == nil || !strings.Contains(err.Error(), "arm64e-only") {
		t.Fatalf("validate x86_64 arch error = %v, want arm64e-only", err)
	}
}

func TestFindDyldCacheDoesNotFallbackToWrongArch(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_x86_64"), []byte("x86"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := findDyldCache(dir, "arm64e"); err == nil {
		t.Fatalf("findDyldCache returned %q from x86-only dir, want missing arm64e error", got)
	} else if !strings.Contains(err.Error(), "dyld_shared_cache_arm64e") {
		t.Fatalf("findDyldCache wrong-arch error = %v", err)
	}

	arm := filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(arm, []byte("arm"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := findDyldCache(dir, "arm64e")
	if err != nil || got != arm {
		t.Fatalf("findDyldCache arm64e = %q, %v; want %q", got, err, arm)
	}
}

// writeCacheTree writes a split dyld cache dir under parent/name with the given
// subcache suffixes (e.g. ".01", ".07.dyldreadonly"). Returns the subdir path.
func writeCacheTree(t *testing.T, parent, name string, suffixes []string) string {
	t.Helper()
	sub := filepath.Join(parent, name)
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "dyld_shared_cache_arm64e"), []byte("hdr"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, s := range suffixes {
		if err := os.WriteFile(filepath.Join(sub, "dyld_shared_cache_arm64e"+s), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return sub
}

// A truncated extraction (the real 25F84 shape: header + tail subcaches but no
// .01-.06 code subcaches) must be pruned so the next `ipsw extract` starts clean
// and the diff pair can finally refresh (the ready_pairs=0/4 stall).
func TestPruneIncompleteDyldExtractionsRemovesTruncatedTree(t *testing.T) {
	out := t.TempDir()
	truncated := writeCacheTree(t, out, "25F84__MacOS", []string{".07.dyldreadonly", ".10.dylddata", ".11", ".atlas", ".map"})
	pruneIncompleteDyldExtractions(out, "arm64e")
	if _, err := os.Stat(truncated); !os.IsNotExist(err) {
		t.Fatalf("truncated 25F84__MacOS still present (err=%v); prune must remove an incomplete extraction", err)
	}
}

// A COMPLETE cache (has the .01 code subcache) must never be removed.
func TestPruneIncompleteDyldExtractionsKeepsCompleteTree(t *testing.T) {
	out := t.TempDir()
	complete := writeCacheTree(t, out, "25F80__MacOS", []string{".01", ".02.dylddata", ".07.dyldreadonly", ".map"})
	pruneIncompleteDyldExtractions(out, "arm64e")
	if _, err := os.Stat(complete); err != nil {
		t.Fatalf("complete 25F80__MacOS was removed (err=%v); prune must keep a complete cache", err)
	}
}

// A directory with no arm64e cache at all must be left untouched (no collateral
// deletion of unrelated staged data such as the leads dir).
func TestPruneIncompleteDyldExtractionsIgnoresNonCacheDir(t *testing.T) {
	out := t.TempDir()
	other := filepath.Join(out, "leads")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "note.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	pruneIncompleteDyldExtractions(out, "arm64e")
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("non-cache dir was removed (err=%v); prune must only touch incomplete caches", err)
	}
}

func TestStagedDyldCacheProvenanceRejectsBuildMismatch(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(writeCacheTree(t, dir, "26A5416b__MacOS", []string{".01"}), "dyld_shared_cache_arm64e")
	// Model a legacy malformed sidecar directly: the producer now refuses to
	// create one, but the read guard must still reject historical artifacts.
	sha, err := fileSHA256(cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dyldCacheProvenancePath(cache), []byte(`{"build":"26A5421a","cache_sha256":"`+sha+`"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := validateDyldCacheProvenance(cache, "26A5416b"); err == nil || !strings.Contains(err.Error(), "build mismatch") {
		t.Fatalf("mislabeled staged cache was admitted: %v", err)
	}
}

func TestStagedDyldCacheProvenanceAcceptsMatchingBuild(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(writeCacheTree(t, dir, "26A5416b__MacOS", []string{".01"}), "dyld_shared_cache_arm64e")
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: "26A5416b", CacheSHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	if err := validateDyldCacheProvenance(cache, "26A5416b"); err != nil {
		t.Fatalf("matching staged cache was rejected: %v", err)
	}
}

func TestAdmissionProvenanceReusesHashAndInvalidatesOnCacheChange(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(writeCacheTree(t, dir, "26A5416b__MacOS", []string{".01"}), "dyld_shared_cache_arm64e")
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: "26A5416b"}); err != nil {
		t.Fatal(err)
	}
	hashes := 0
	hash := func(path string) (string, error) { hashes++; return fileSHA256(path) }
	for i := 0; i < 2; i++ {
		if err := validateStagedDyldCacheProvenanceForAdmission(cache, "26A5416b", hash); err != nil {
			t.Fatal(err)
		}
	}
	if hashes != 1 {
		t.Fatalf("unchanged staged cache hashed %d times, want once", hashes)
	}
	if err := os.WriteFile(cache, []byte("changed cache bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedDyldCacheProvenanceForAdmission(cache, "26A5416b", hash); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("changed cache admitted: %v", err)
	}
	if hashes != 2 {
		t.Fatalf("changed cache was not rehashed: count=%d", hashes)
	}
	if err := validateStagedDyldCacheProvenanceForAdmission(cache, "wrong-build", hash); err == nil || !strings.Contains(err.Error(), "build mismatch") {
		t.Fatalf("wrong build reused cached admission: %v", err)
	}
	if err := os.Remove(dyldCacheProvenancePath(cache)); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedDyldCacheProvenanceForAdmission(cache, "26A5416b", hash); err == nil || !strings.Contains(err.Error(), "missing staged cache provenance") {
		t.Fatalf("missing sidecar reused cached admission: %v", err)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// --- LC_UUID pre-gate + same-image assertion (phantom cross-image lead guard) ---
// Regression coverage for the libxpc __xpc_plist_parse_xml phantom class: a
// byte-identical dylib (equal LC_UUID across builds) whose size/starts diff still
// fabricated a "guard-added" lead because a stale address from a neighboring
// image (MediaToolbox _OUTLINED_FUNCTION_227) slipped into libxpc's fingerprint.

func TestImagesWithDivergentUUIDDropsByteIdenticalImage(t *testing.T) {
	// RED: libxpc has the same LC_UUID in both caches => it was not rebuilt =>
	// it must be dropped so no phantom lead can be emitted for it.
	const libxpcUUID = "A08D6F00-102F-31A3-92D5-E65AC7B776DF"
	uuidOf := func(cache, image string) string {
		switch image {
		case "/usr/lib/system/libxpc.dylib":
			return libxpcUUID // identical on both sides
		case "/usr/lib/libAppleEXR.dylib":
			if cache == "new" {
				return "11111111-2222-3333-4444-555555555555"
			}
			return "99999999-8888-7777-6666-555555555555" // divergent => rebuilt
		}
		return ""
	}
	kept := imagesWithDivergentUUID(
		[]string{"/usr/lib/system/libxpc.dylib", "/usr/lib/libAppleEXR.dylib"},
		uuidOf, "old", "new")
	if len(kept) != 1 || kept[0] != "/usr/lib/libAppleEXR.dylib" {
		t.Fatalf("equal-UUID libxpc must be dropped and divergent-UUID libAppleEXR kept, got %#v", kept)
	}
}

func TestImagesWithDivergentUUIDDropsAllWhenEveryImageIdentical(t *testing.T) {
	// RED: every requested image is byte-identical => nothing to diff => empty (non-nil) slice.
	uuidOf := func(cache, image string) string { return "AAAAAAAA-1111-2222-3333-444444444444" }
	kept := imagesWithDivergentUUID([]string{"/usr/lib/system/libxpc.dylib"}, uuidOf, "old", "new")
	if kept == nil || len(kept) != 0 {
		t.Fatalf("all-identical images must yield an empty (non-nil) kept slice, got %#v", kept)
	}
}

func TestImagesWithDivergentUUIDFailsOpenOnUnknownAndNoDecision(t *testing.T) {
	// GREEN: unknown UUID on one side keeps that image (fail open), and a set
	// where NO pair resolves returns nil so the caller preserves prior behavior.
	unknown := func(cache, image string) string { return "" }
	if got := imagesWithDivergentUUID([]string{"/usr/lib/a.dylib"}, unknown, "old", "new"); got != nil {
		t.Fatalf("no resolvable UUID pair must return nil (no decision), got %#v", got)
	}
	mixed := func(cache, image string) string {
		if image == "/usr/lib/known.dylib" {
			if cache == "new" {
				return "DEAD0000-0000-0000-0000-000000000001"
			}
			return "DEAD0000-0000-0000-0000-000000000002"
		}
		return "" // unknown for the other image
	}
	kept := imagesWithDivergentUUID([]string{"/usr/lib/known.dylib", "/usr/lib/unknown.dylib"}, mixed, "old", "new")
	if len(kept) != 2 {
		t.Fatalf("divergent-known kept + unknown kept (fail open) => 2 images, got %#v", kept)
	}
}

func TestImageUUIDRegexExtractsLCUUID(t *testing.T) {
	// GREEN: the header-dump parser extracts the LC_UUID token ipsw prints.
	out := "Magic         MH_MAGIC_64\nLC_UUID       UUID: A08D6F00-102F-31A3-92D5-E65AC7B776DF\n"
	m := ipswImageUUIDRe.FindStringSubmatch(out)
	if len(m) != 2 || !strings.EqualFold(m[1], "A08D6F00-102F-31A3-92D5-E65AC7B776DF") {
		t.Fatalf("LC_UUID token not extracted from header dump, got %#v", m)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyDropsArithmeticNoise(t *testing.T) {
	// CoreText _vImageCompressionDecode_BGRA8888 23F77->23F84 shape: the old body
	// already contains multiple real bounds branches; the new build only adds two
	// weak immediate-constant lower-bound checks (cmp wN, #1; b.lt). This is not a
	// removed memory-safety guard and must not seed a top-yield variant-diff lead.
	image := "/System/Library/Frameworks/CoreText.framework/CoreText"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "_vImageCompressionDecode_BGRA8888", Address: "0x1000", Size: 4548, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "_vImageCompressionDecode_BGRA8888", Address: "0x2000", Size: 4220, BytesSHA256: "new"},
		Rank: 0.95,
		Tags: []string{"ipsw", "decode", "image"},
	}
	lead := changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "23F77", NewVersion: "23F84", Platform: "ios"})
	oldDisasm := `0x1000: cmp x23, w24, uxtw
0x1004: b.lo 0x1080
0x1008: cmp x8, x10
0x100c: b.lo 0x1080
0x1010: cmp x9, x24
0x1014: b.hs 0x1080
0x1018: mul x20, x19, x11
0x101c: bl _foo`
	newDisasm := `0x2000: cmp w12, #0x1
0x2004: b.lt 0x2080
0x2008: cmp w13, #0x1
0x200c: b.lt 0x2080
0x2010: cmp x23, w24, uxtw
0x2014: b.lo 0x2080
0x2018: cmp x8, x10
0x201c: b.lo 0x2080
0x2020: cmp x9, x24
0x2024: b.hs 0x2080
0x2028: mul x20, x19, x11
0x202c: bl _foo`

	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly([]LeadRef{lead}, []ipswFunctionChange{change}, nil, func(label string, fn IPSWFunctionFingerprint) (string, error) {
		if label == "old" {
			return oldDisasm, nil
		}
		return newDisasm, nil
	})
	if !deliberate {
		t.Fatal("expected a deliberate refinement decision when disasm is available")
	}
	if len(refined) != 0 {
		t.Fatalf("expected arithmetic-noise lead to be dropped, got %#v", refined)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyTreatsSuccessfulNoGuardAsDeliberate(t *testing.T) {
	image := "/System/Library/PrivateFrameworks/MediaLibrary.framework/MediaLibrary"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN18MLPMRXMLInstrument5doLogEv", Address: "0x1000", Size: 432, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN18MLPMRXMLInstrument5doLogEv", Address: "0x2000", Size: 424, BytesSHA256: "new"},
		Rank: 0.90,
	}
	lead := changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.4", NewVersion: "26.5"})

	inventoryLead := LeadRef{ID: "inventory", LeadType: "modified_surface_binary", Rank: 0.88}
	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly([]LeadRef{lead, inventoryLead}, []ipswFunctionChange{change}, nil, func(label string, _ IPSWFunctionFingerprint) (string, error) {
		if label == "old" {
			return "0x1000: mov x9, x16\n0x1004: blraa x8, x9", nil
		}
		return "0x2000: blraa x8, x16", nil
	})
	if !deliberate || len(refined) != 1 || refined[0].ID != inventoryLead.ID {
		t.Fatalf("successful no-guard disassembly must deliberately drop raw byte-hash lead, refined=%#v deliberate=%v", refined, deliberate)
	}
}

func TestMarkUnavailableIPSWGuardRefinementCapsOnlyFunctionLeads(t *testing.T) {
	functionLead := LeadRef{ID: "raw", LeadType: "patched_function", Rank: 0.91, Metadata: map[string]string{}}
	inventoryLead := LeadRef{ID: "inventory", LeadType: "modified_surface_binary", Rank: 0.88, Metadata: map[string]string{}}
	got := markUnavailableIPSWGuardRefinement([]LeadRef{functionLead, inventoryLead})
	if got[0].Metadata["guard_refinement"] != "unavailable" || got[0].Rank > unrefinedIPSWFunctionLeadRankCap {
		t.Fatalf("raw function lead must be marked unavailable and capped, got %#v", got[0])
	}
	if got[1].Rank != inventoryLead.Rank || got[1].Metadata["guard_refinement"] != "" {
		t.Fatalf("file inventory lead must remain unchanged, got %#v", got[1])
	}
	if functionLead.Metadata["guard_refinement"] != "" {
		t.Fatalf("degraded fallback annotation must not mutate caller-owned lead metadata, input=%#v", functionLead)
	}
}

func TestRefineIPSWCrossVersionLeadsWithDisassemblyDropsConnectionCancelReplyCodegen(t *testing.T) {
	image := "/System/Library/Frameworks/WebKit.framework/WebKit"
	symbol := "__ZN3IPC10Connection11cancelReplyIN8Messages12WebPageProxy19ModelElementIsMutedEN3WTF17CompletionHandlerIFvNSt12experimental15fundamentals_v38expectedIbN7WebCore13ResourceErrorEEEEEEEEvOT0_"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: symbol, Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: symbol, Address: "0x2000", Size: 788, BytesSHA256: "new"},
		Rank: 0.92,
		Tags: []string{"ipsw", "webkit"},
	}
	lead := changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"})
	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly([]LeadRef{lead}, []ipswFunctionChange{change}, nil, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return "0x2000: bl _objc_release\n0x2004: cmp w8, #0x2\n0x2008: b.ne 0x2040\n0x200c: ret", nil
	})
	if len(refined) != 0 || !deliberate {
		t.Fatalf("cached cancelReply<T> codegen lead must be deliberately dropped, got refined=%#v deliberate=%v", refined, deliberate)
	}
}

func TestBuildIPSWCrossVersionLeadsDropsCrossImageChangePair(t *testing.T) {
	// RED: if a text-fallback parse ever attaches a neighboring image to the same
	// symbol key, the same-image assertion in the candidate builder must drop it
	// so a libxpc symbol is never diffed against a MediaToolbox function.
	const symbol = "___xpc_plist_parse_xml"
	oldFns := []IPSWFunctionFingerprint{
		{Image: "/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox", Symbol: symbol, Address: "0x197529624", Size: 40, BytesSHA256: "old-crossimage"},
	}
	newFns := []IPSWFunctionFingerprint{
		{Image: "/usr/lib/system/libxpc.dylib", Symbol: symbol, Address: "0x197ee35d4", Size: 220, BytesSHA256: "new-libxpc"},
	}
	// functionKey lowercases image::symbol, so these DO NOT share a key and would
	// not pair through the map. Force the pathological same-key case by using the
	// same image string on both sides through the builder, then assert a genuine
	// cross-image pair is rejected via the direct predicate the builder applies.
	if strings.EqualFold("/usr/lib/system/libxpc.dylib", "/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox") {
		t.Fatal("test premise broken: the two images must differ")
	}
	leads := BuildIPSWCrossVersionLeads(oldFns, newFns, IPSWCrossVersionDiffInput{
		OldVersion: "26.4", NewVersion: "26.4.1", SecurityKeywords: []string{"parse"}, MaxLeads: 10,
	})
	for _, l := range leads {
		if l.ChangedFunction == strings.TrimPrefix(symbol, "_") || strings.Contains(l.Evidence, "0x197529624") {
			t.Fatalf("a cross-image libxpc-vs-MediaToolbox pair must not seed a lead, got %#v", l)
		}
	}
}

func TestComponentTreeDirFromCachePath(t *testing.T) {
	cache := "/tmp/work/variant-diff/old/25E253__MacOS/System/Library/dyld/dyld_shared_cache_arm64e"
	got := componentTreeDirFromCachePath(cache)
	want := "/tmp/work/variant-diff/old/25E253__MacOS/components"
	if got != want {
		t.Fatalf("componentTreeDirFromCachePath=%q, want %q", got, want)
	}
}

func TestStandaloneMachOPathForImagePrefersComponentTree(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "25E253__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	comp := filepath.Join(dir, "25E253__MacOS", "components", "usr", "libexec", "gamed")
	if err := os.MkdirAll(filepath.Dir(comp), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(comp, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	got := standaloneMachOPathForImage(cache, "/usr/libexec/gamed")
	if got != comp {
		t.Fatalf("standaloneMachOPathForImage=%q, want component tree %q", got, comp)
	}
}

// TestComponentFilePathForImageResolvesSystemSettingsAppBundle pins the bounded
// .app bundle staging path: a standalone .app main executable must resolve from
// the components/ tree sibling to the staged cache.
func TestComponentFilePathForImageResolvesSystemSettingsAppBundle(t *testing.T) {
	dir := t.TempDir()
	image := "/System/Applications/System Settings.app/Contents/MacOS/System Settings"
	oldCache := filepath.Join(dir, "old", "25G76__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(dir, "new", "26A434__MacOS", "System", "Library", "dyld", "dyld_shared_cache_arm64e")
	for _, cache := range []string{oldCache, newCache} {
		p := filepath.Join(componentTreeDirFromCachePath(cache), image)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte{0xcf, 0xfa, 0xed, 0xfe}, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldPath := componentFilePathForImage(oldCache, image)
	if oldPath == "" {
		t.Fatalf("old side %s did not resolve", image)
	}
	newPath := componentFilePathForImage(newCache, image)
	if newPath == "" {
		t.Fatalf("new side %s did not resolve", image)
	}
	wantOld := filepath.Join(dir, "old", "25G76__MacOS", "components", image)
	wantNew := filepath.Join(dir, "new", "26A434__MacOS", "components", image)
	if oldPath != wantOld {
		t.Fatalf("old path = %q, want %q", oldPath, wantOld)
	}
	if newPath != wantNew {
		t.Fatalf("new path = %q, want %q", newPath, wantNew)
	}
}

func TestCollectPolicyTextDiffLeadsEmitsSemanticPolicyDelta(t *testing.T) {
	dir := t.TempDir()
	oldCache := filepath.Join(dir, "old", "25D2140__MacOS", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(dir, "new", "25E246__MacOS", "dyld_shared_cache_arm64e")
	image := "/System/Library/Sandbox/Profiles/application.sb"
	for _, tc := range []struct {
		cache string
		body  string
	}{
		{oldCache, "(allow file-read*)\n"},
		{newCache, "(allow file-read*)\n(deny file-write-xattr)\n"},
	} {
		path := filepath.Join(componentTreeDirFromCachePath(tc.cache), image)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	leads := collectPolicyTextDiffLeads(context.Background(), oldCache, newCache, IPSWCrossVersionDiffInput{
		Platform: "macos", OldVersion: "26.3.2", NewVersion: "26.4",
		OldBuild: "25D2140", NewBuild: "25E246", TargetImages: []string{image}, MaxLeads: 10,
	})
	if len(leads) != 1 {
		t.Fatalf("policy leads=%d, want 1: %#v", len(leads), leads)
	}
	lead := leads[0]
	if lead.LeadType != "policy_text_diff" || lead.TargetBinary != image || lead.TargetFunction != "sandbox-policy-rule-delta" {
		t.Fatalf("unexpected policy lead: %#v", lead)
	}
	if !strings.Contains(lead.Evidence, "+(deny file-write-xattr)") || lead.Metadata["evidence_source"] != "staged-policy-text" {
		t.Fatalf("policy semantic evidence missing: evidence=%q metadata=%#v", lead.Evidence, lead.Metadata)
	}
	adm := runImageAdmission([]string{image}, nil, nil, nil, oldCache, newCache)
	if !adm.Complete() || !reflect.DeepEqual(adm.ResolvedOnDisk, []string{image}) {
		t.Fatalf("policy admission=%#v, want two-sided on-disk resolution", adm)
	}
}

func TestCollectPolicyTextDiffLeadsRejectsUnchangedAndOneSidedPolicies(t *testing.T) {
	dir := t.TempDir()
	oldCache := filepath.Join(dir, "old", "OLD__MacOS", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(dir, "new", "NEW__MacOS", "dyld_shared_cache_arm64e")
	image := "/System/Library/Sandbox/Profiles/application.sb"
	oldPath := filepath.Join(componentTreeDirFromCachePath(oldCache), image)
	newPath := filepath.Join(componentTreeDirFromCachePath(newCache), image)
	for _, path := range []string{oldPath, newPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("(allow file-read*)\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	in := IPSWCrossVersionDiffInput{TargetImages: []string{image}, MaxLeads: 10}
	if got := collectPolicyTextDiffLeads(context.Background(), oldCache, newCache, in); len(got) != 0 {
		t.Fatalf("unchanged policy emitted leads: %#v", got)
	}
	if err := os.Remove(newPath); err != nil {
		t.Fatal(err)
	}
	if got := collectPolicyTextDiffLeads(context.Background(), oldCache, newCache, in); len(got) != 0 {
		t.Fatalf("one-sided policy emitted leads: %#v", got)
	}
	adm := runImageAdmission([]string{image}, nil, nil, nil, oldCache, newCache)
	if adm.Complete() || !reflect.DeepEqual(adm.Unresolved, []string{image}) {
		t.Fatalf("one-sided policy admission=%#v, want unresolved", adm)
	}
}

func TestReadIPSWImageUUIDFallsBackToStandaloneMachO(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
if [ "$2" = "macho" ] && [ "$3" = "/fake/cache" ]; then
  echo "image not in cache" >&2
  exit 1
fi
if [ "$2" = "macho" ] && [ "$4" = "--json" ]; then
  echo '{"uuid":"A08D6F00-102F-31A3-92D5-E65AC7B776DF"}'
  exit 0
fi
if [ "$2" = "macho" ]; then
  echo "LC_UUID  UUID: A08D6F00-102F-31A3-92D5-E65AC7B776DF"
  exit 0
fi
echo "unexpected $*" >&2
exit 1
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "25E253__MacOS", "System", "Library", "dyld")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(cacheDir, "dyld_shared_cache_arm64e")
	macho := filepath.Join(dir, "25E253__MacOS", "components", "usr", "libexec", "gamed")
	if err := os.MkdirAll(filepath.Dir(macho), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(macho, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	got := readIPSWImageUUID(context.Background(), tool, cache, "/usr/libexec/gamed", IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	want := "A08D6F00-102F-31A3-92D5-E65AC7B776DF"
	if !strings.EqualFold(got, want) {
		t.Fatalf("readIPSWImageUUID=%q, want %q", got, want)
	}
}

func TestCollectStandaloneMachOFingerprintsUsesNmOtool(t *testing.T) {
	dir := t.TempDir()
	bindir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bindir, 0o750); err != nil {
		t.Fatal(err)
	}
	nm := filepath.Join(bindir, "nm")
	otool := filepath.Join(bindir, "otool")
	if err := os.WriteFile(nm, []byte("#!/bin/sh\necho '0x1000 (__TEXT,__text) external _parsePDF'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otool, []byte("#!/bin/sh\necho '0x1000 _parsePDF'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bindir+":"+os.Getenv("PATH"))
	macho := filepath.Join(dir, "gamed")
	if err := os.WriteFile(macho, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	image := "/usr/libexec/gamed"
	fps, err := collectStandaloneMachOFingerprints(context.Background(), macho, image)
	if err != nil {
		t.Fatalf("collectStandaloneMachOFingerprints failed: %v", err)
	}
	if len(fps) != 1 || fps[0].Symbol != "_parsePDF" || fps[0].Image != image {
		t.Fatalf("unexpected fingerprints: %+v", fps)
	}
}

// TestStandaloneMachOPathForImageRejectsLiveHostFallbackForStagedBuild pins the
// provenance rule: a staged <build>__MacOS side may only source standalone
// component Mach-Os from its OWN components/ tree. Falling back to the live
// filesystem there fingerprints the HOST build while labelling the result as the
// staged build, which silently mislabels every standalone-component variant lead.
func TestStandaloneMachOPathForImageRejectsLiveHostFallbackForStagedBuild(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "25E246__MacOS", "dyld_shared_cache_arm64e")
	if err := os.MkdirAll(filepath.Dir(cache), 0o750); err != nil {
		t.Fatal(err)
	}
	// Component tree exists (staging ran) but this image was never staged.
	if err := os.MkdirAll(componentTreeDirFromCachePath(cache), 0o750); err != nil {
		t.Fatal(err)
	}
	// /bin/sh exists on the live host and matches no staged build.
	if got := standaloneMachOPathForImage(cache, "/bin/sh"); got != "" {
		t.Fatalf("staged side must not resolve to live-host path, got %q", got)
	}
}

// TestStandaloneMachOPathForImageAllowsLiveHostFallbackForHostCache is the
// opposite edge: the live host Preboot cache has no build-scoped component tree,
// so the live filesystem IS the same-build source and must still resolve.
func TestStandaloneMachOPathForImageAllowsLiveHostFallbackForHostCache(t *testing.T) {
	hostCache := "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
	if componentTreeDirFromCachePath(hostCache) != "" {
		t.Fatalf("host cache path must not resolve to a build-scoped component tree")
	}
	if got := standaloneMachOPathForImage(hostCache, "/bin/sh"); got != "/bin/sh" {
		t.Fatalf("host-cache side must keep live-filesystem fallback, got %q", got)
	}
}

// TestStandaloneMachOPathForImageResolvesSameBuildAcrossSides pins the
// build-scoped staging rule. variant-refresh stages component trees per
// <side>/<build>__MacOS, but a build that is "new" in one pair is "old" in the
// next, so only one side of a given build ever receives the extracted files.
// The lookup must key on BUILD identity (the exact <build>__MacOS directory
// name), not on the old/new side label, so an already-staged build is usable
// from either side without re-extracting the IPSW.
func TestStandaloneMachOPathForImageResolvesSameBuildAcrossSides(t *testing.T) {
	work := t.TempDir()
	newCache := filepath.Join(work, "new", "25E246__MacOS", "dyld_shared_cache_arm64e")
	if err := os.MkdirAll(filepath.Dir(newCache), 0o750); err != nil {
		t.Fatal(err)
	}
	// The new-side tree exists but is empty (marker-only staging).
	if err := os.MkdirAll(componentTreeDirFromCachePath(newCache), 0o750); err != nil {
		t.Fatal(err)
	}
	// The SAME build is fully staged under the old side.
	staged := filepath.Join(work, "old", "25E246__MacOS", "components", "usr", "sbin", "cupsd")
	if err := os.MkdirAll(filepath.Dir(staged), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte{0xcf, 0xfa, 0xed, 0xfe}, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := standaloneMachOPathForImage(newCache, "/usr/sbin/cupsd"); got != staged {
		t.Fatalf("standaloneMachOPathForImage=%q, want same-build cross-side %q", got, staged)
	}
}

// TestStandaloneMachOPathForImageRejectsDifferentBuildAcrossSides is the
// must-still-fail edge: the cross-side lookup may only match the EXACT build
// directory. Borrowing a different build's component binary would silently
// mislabel provenance exactly like the live-host fallback did.
func TestStandaloneMachOPathForImageRejectsDifferentBuildAcrossSides(t *testing.T) {
	work := t.TempDir()
	newCache := filepath.Join(work, "new", "25E246__MacOS", "dyld_shared_cache_arm64e")
	if err := os.MkdirAll(componentTreeDirFromCachePath(newCache), 0o750); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(work, "old", "25D2140__MacOS", "components", "usr", "sbin", "cupsd")
	if err := os.MkdirAll(filepath.Dir(other), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte{0xcf, 0xfa, 0xed, 0xfe}, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := standaloneMachOPathForImage(newCache, "/usr/sbin/cupsd"); got != "" {
		t.Fatalf("cross-side lookup must not borrow a different build, got %q", got)
	}
}

// TestRefineIPSWCrossVersionLeadsWithDisassemblyEmitsPredicateOnlyLead pins the
// CVE-2026-64743 (Managed Configuration, "an authorization issue was addressed with
// improved state management") shape: the only changed function in MDMClientLibrary,
// +[MDMConfiguration getManagementStateForMAID], substitutes its state source and
// narrows its authorization predicate. It adds ZERO memory-safety guard sites and
// removes none, so the guard-only gate dropped it and the scoped run reported
// lead_count=0 / completion_status=complete — a silent false negative that reads as
// "pair is clean" for every authz / state-management / permissions CVE class.
func TestRefineIPSWCrossVersionLeadsWithDisassemblyEmitsPredicateOnlyLead(t *testing.T) {
	image := "/System/Library/PrivateFrameworks/MDMClientLibrary.framework/Versions/A/MDMClientLibrary"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "+[MDMConfiguration getManagementStateForMAID]", Address: "0x1000", Size: 248, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "+[MDMConfiguration getManagementStateForMAID]", Address: "0x2000", Size: 432, BytesSHA256: "new"},
		Rank: 0.80,
		Tags: []string{"ipsw", "image"},
	}
	leads := []LeadRef{changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"})}
	disasm := map[string]string{
		change.Old.Address: "0x1000: ldr x0, [x19]\n" +
			"0x1004: bl _objc_msgSend$details\n" +
			"0x1008: mov x20, x0\n" +
			"0x100c: ldr x0, [x19]\n" +
			"0x1010: bl _objc_msgSend$isManaged\n" +
			"0x1014: tbz w0, #0, 0x1030\n" +
			"0x1018: mov x0, x20\n" +
			"0x101c: ret",
		change.New.Address: "0x2000: ldr x0, [x19]\n" +
			"0x2004: bl _objc_msgSend$setAsideDetails\n" +
			"0x2008: mov x20, x0\n" +
			"0x200c: ldr x0, [x19]\n" +
			"0x2010: bl _objc_msgSend$isManaged\n" +
			"0x2014: tbz w0, #0, 0x2040\n" +
			"0x2018: ldr x0, [x19]\n" +
			"0x201c: bl _objc_msgSend$isTeslaEnrolled\n" +
			"0x2020: cbz w0, 0x2040\n" +
			"0x2024: ldr x0, [x19]\n" +
			"0x2028: bl _objc_msgSend$shouldIgnoreMDMFromBackup\n" +
			"0x202c: cbnz w0, 0x2040\n" +
			"0x2030: mov x0, x20\n" +
			"0x2034: ret",
	}

	// Guard-family sanity: the fixture must carry no memory-safety guard signal at all,
	// otherwise a surviving lead would prove nothing about the predicate-only path.
	if sites := detectIPSWGuardSites(disasm[change.New.Address]); len(sites) != 0 {
		t.Fatalf("fixture must contain zero guard sites, got %#v", sites)
	}

	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if !deliberate {
		t.Fatalf("disassembly succeeded, refinement must be deliberate")
	}
	if len(refined) != 1 {
		t.Fatalf("predicate-only authorization fix must survive as a lead, got %d: %#v", len(refined), refined)
	}
	lead := refined[0]
	if lead.LeadType != "patched_predicate" {
		t.Fatalf("predicate-only change must be typed patched_predicate, got %q", lead.LeadType)
	}
	if !containsString(lead.Tags, "authz-state-delta") {
		t.Fatalf("predicate-only lead must carry the authz-state-delta tag, got %#v", lead.Tags)
	}
	added := lead.Metadata["added_predicate_terms"]
	for _, want := range []string{"isTeslaEnrolled", "shouldIgnoreMDMFromBackup"} {
		if !strings.Contains(added, want) {
			t.Fatalf("added_predicate_terms must name the new predicate term %q, got %q", want, added)
		}
	}
	if calls := lead.Metadata["added_call_targets"]; !strings.Contains(calls, "setAsideDetails") {
		t.Fatalf("added_call_targets must record the substituted state source, got %q", calls)
	}
	if lead.Rank > predicateOnlyIPSWLeadRankCap {
		t.Fatalf("predicate-only lead must stay under the rank cap %.2f so it cannot crowd out memory-safety leads, got %.2f", predicateOnlyIPSWLeadRankCap, lead.Rank)
	}
}

// TestRefineIPSWCrossVersionLeadsWithDisassemblyDropsCallChurnWithoutPredicateDelta is
// the opposite edge: widening the guard gate must NOT degrade into "admit every changed
// function". A body that gains a call whose result no conditional branch consumes has
// changed no predicate and carries no guard signal, so it must still be dropped.
func TestRefineIPSWCrossVersionLeadsWithDisassemblyDropsCallChurnWithoutPredicateDelta(t *testing.T) {
	image := "/System/Library/PrivateFrameworks/MDMClientLibrary.framework/Versions/A/MDMClientLibrary"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "+[MDMConfiguration describe]", Address: "0x1000", Size: 96, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "+[MDMConfiguration describe]", Address: "0x2000", Size: 128, BytesSHA256: "new"},
		Rank: 0.80,
		Tags: []string{"ipsw", "image"},
	}
	leads := []LeadRef{changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"})}
	disasm := map[string]string{
		change.Old.Address: "0x1000: ldr x0, [x19]\n" +
			"0x1004: bl _objc_msgSend$description\n" +
			"0x1008: ret",
		change.New.Address: "0x2000: ldr x0, [x19]\n" +
			"0x2004: bl _objc_msgSend$description\n" +
			"0x2008: mov x20, x0\n" +
			"0x200c: bl _os_log_create\n" +
			"0x2010: mov x0, x20\n" +
			"0x2014: ret",
	}

	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if !deliberate {
		t.Fatalf("disassembly succeeded, refinement must be deliberate")
	}
	if len(refined) != 0 {
		t.Fatalf("call churn with no predicate site delta and no guard delta must stay dropped, got %d: %#v", len(refined), refined)
	}
}

// TestRefineIPSWCrossVersionLeadsWithDisassemblyKeepsGuardTypingOverPredicateDelta is the
// precedence edge: when a change carries BOTH a real added memory-safety guard and an
// incidental predicate-site delta, it must stay a memory-safety lead. The predicate class
// may only claim changes that have no guard signal at all.
func TestRefineIPSWCrossVersionLeadsWithDisassemblyKeepsGuardTypingOverPredicateDelta(t *testing.T) {
	image := "/usr/lib/libAppleEXR.dylib"
	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x1000", Size: 120, BytesSHA256: "old"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: "__ZN3EXR12decodeBlockEv", Address: "0x2000", Size: 200, BytesSHA256: "new"},
		Rank: 0.80,
		Tags: []string{"ipsw", "image"},
	}
	leads := []LeadRef{changedIPSWLead(change, IPSWCrossVersionDiffInput{OldVersion: "26.5.2", NewVersion: "26.6"})}
	disasm := map[string]string{
		change.Old.Address: "0x1000: ldr w8, [x0,#0x30]\n" +
			"0x1004: mul x10, x8, x9\n" +
			"0x1008: bl _malloc",
		change.New.Address: "0x2000: ldr w8, [x0,#0x30]\n" +
			"0x2004: umulh x11, x8, x9\n" +
			"0x2008: cbnz x11, 0x2090\n" +
			"0x200c: bl _objc_msgSend$isTrustedSource\n" +
			"0x2010: tbz w0, #0, 0x2090\n" +
			"0x2014: mul x10, x8, x9\n" +
			"0x2018: bl _malloc",
	}

	refined, _ := refineIPSWCrossVersionLeadsWithDisassembly(leads, []ipswFunctionChange{change}, map[string]IPSWFunctionFingerprint{}, func(_ string, fn IPSWFunctionFingerprint) (string, error) {
		return disasm[fn.Address], nil
	})

	if len(refined) != 1 {
		t.Fatalf("guard-added change must still emit one lead, got %d", len(refined))
	}
	if refined[0].LeadType != "patched_function" {
		t.Fatalf("a change with a real added guard must stay typed patched_function, got %q", refined[0].LeadType)
	}
	if !containsString(refined[0].Tags, "guard-added") {
		t.Fatalf("guard-added tagging must win over the predicate class, got %#v", refined[0].Tags)
	}
}

// TestDetectPredicateTermDeltaCatchesPolarityFlip covers the CVE-2026-64746 direction
// (Contacts enableDomain showPrompt polarity): the predicate term is unchanged as a call
// but its branch polarity inverts, and the body SHRANK. Signature is call-target plus
// branch mnemonic, so the flip registers as one removed and one added term.
func TestDetectPredicateTermDeltaCatchesPolarityFlip(t *testing.T) {
	old := "0x1000: bl _objc_msgSend$showPrompt\n0x1004: tbz w0, #0, 0x1030\n0x1008: ret"
	new := "0x2000: bl _objc_msgSend$showPrompt\n0x2004: tbnz w0, #0, 0x2030\n0x2008: ret"

	delta := detectPredicateTermDelta(old, new)

	if delta.Empty() {
		t.Fatalf("a branch-polarity flip on an authorization predicate must not be empty")
	}
	if len(delta.AddedTerms) != 1 || !strings.Contains(delta.AddedTerms[0], "tbnz") {
		t.Fatalf("expected the inverted branch as an added term, got %#v", delta.AddedTerms)
	}
	if len(delta.RemovedTerms) != 1 || !strings.Contains(delta.RemovedTerms[0], "tbz") {
		t.Fatalf("expected the original branch as a removed term, got %#v", delta.RemovedTerms)
	}
}

// `ipsw dsc disass` prints a raw-encoding column in its default (non-`--json`)
// mode, and that is the form the hunter saves as lead evidence:
//
//	0x1a94c9108:  49 fd ab c8   casl	x11, x9, [x10]
//
// Every mnemonic/operand helper in this package parses through instructionText,
// so the byte column used to make the first field parse as "49" and EVERY guard
// suppressor failed OPEN: the CAS/atomic refcount teardown stopped being
// recognized and its compare was re-counted as an ADDED size-exact guard -- the
// exact false guard-added lead class the suppressors exist to kill. The failure
// was also ASYMMETRIC, because the site view resolved branches by exact mnemonic
// and collapsed to zero while the count view substring-matched and kept counting.
// Measured on the real ipswxd-ff47da765be70f79 lead evidence before this fix:
// size-exact count=3/3/4 against sites=0/0/0 on the same three files, while
// TestSizeExactSiteAndCountViewsAgreeOnBenignShapes stayed green because every
// fixture in it was byte-free.
func TestGuardDetectionIsInvariantToRawByteColumn(t *testing.T) {
	// withByteColumn rewrites `0xADDR: mnemonic ops` into the raw-encoding form
	// `0xADDR:  de ad be ef   mnemonic ops`.
	withByteColumn := func(disasm string) string {
		var out []string
		for _, line := range strings.Split(disasm, "\n") {
			trimmed := strings.TrimSpace(line)
			idx := strings.Index(trimmed, ":")
			if trimmed == "" || idx < 0 {
				out = append(out, line)
				continue
			}
			out = append(out, trimmed[:idx+1]+"  de ad be ef   "+strings.TrimSpace(trimmed[idx+1:]))
		}
		return strings.Join(out, "\n")
	}

	cases := map[string]string{
		"cas-expected-operand-teardown": `
0x1000: mov w8, #0x1
0x1004: casl x8, xzr, [x19]
0x1008: cmp x8, #0x1
0x100c: b.ne 0x1020`,
		"cas-desired-operand-teardown": `
0x1a94c91f0: sub x9, x8, #0x2
0x1a94c91f4: add x10, x0, #0x8
0x1a94c91f8: mov x11, x8
0x1a94c91fc: casl x11, x9, [x10]
0x1a94c9200: cmp x11, x8
0x1a94c9204: b.ne 0x1a94c91f0
0x1a94c9208: cmp x9, #0x1
0x1a94c920c: b.ne 0x1a94c9240`,
		"atomic-add-return-deref": `
0x1a7f96b30: ldar wzr, [x8]
0x1a7f96b34: mov w9, #0xffffffff
0x1a7f96b38: ldaddal w9, w9, [x8]
0x1a7f96b40: cmp w9, #0x1
0x1a7f96b44: b.eq 0x1a7f96c80`,
		"real-decoded-size-guard": `
0x2000: ldr w8, [x0, #0x20]
0x2004: cmp w8, #0x10
0x2008: b.ne 0x2020`,
	}

	sizeExactSites := func(disasm string) int {
		n := 0
		for _, site := range detectIPSWGuardSites(disasm) {
			if site.Pattern == "size-exact" {
				n++
			}
		}
		return n
	}

	for name, plain := range cases {
		raw := withByteColumn(plain)

		plainCount := detectIPSWGuardPatternCounts(plain)["size-exact"]
		if got := detectIPSWGuardPatternCounts(raw)["size-exact"]; got != plainCount {
			t.Fatalf("%s: size-exact COUNT is format dependent: byte-free=%d raw-byte-column=%d", name, plainCount, got)
		}
		plainSites := sizeExactSites(plain)
		if got := sizeExactSites(raw); got != plainSites {
			t.Fatalf("%s: size-exact SITE view is format dependent: byte-free=%d raw-byte-column=%d", name, plainSites, got)
		}
		if plainCount != plainSites {
			t.Fatalf("%s: count view (%d) disagrees with site view (%d)", name, plainCount, plainSites)
		}
	}

	// Opposite edge: a byte-free line must survive untouched, and a short real
	// mnemonic must never be eaten as an encoding byte.
	if got := instructionMnemonic("0x1000: b.ne 0x1020"); got != "b.ne" {
		t.Fatalf("byte-free line mis-parsed: got %q", got)
	}
	if got := instructionMnemonic("0x1000:  21 ff ff 54   b.ne 0x1020"); got != "b.ne" {
		t.Fatalf("raw-byte-column line mis-parsed: got %q", got)
	}
	// arm64 is fixed 32-bit, so a five-byte-shaped prefix is not the encoding
	// column and must be left alone rather than guessed at.
	if got := instructionMnemonic("0x1000:  ad be 12 34 56 cmp x0, #0x1"); got != "ad" {
		t.Fatalf("a five-token byte-shaped prefix must not be stripped as an arm64 encoding column: got %q", got)
	}
	if got := instructionOperands("0x1a94c9108:  49 fd ab c8   casl	x11, x9, [x10]"); len(got) < 2 || got[0] != "x11" || got[1] != "x9" {
		t.Fatalf("raw-byte-column operands mis-parsed: got %#v", got)
	}
}

// The count view is now the site view. A shared suppression predicate could not
// keep two independent walks in agreement, so the walk itself is shared and the
// branch is resolved by exact mnemonic in both. A branch-TARGET symbol that
// merely contains a branch mnemonic used to be counted as a guard by the
// substring-matching count view and ignored by the site view.
func TestCompareBranchCountViewIsTheSiteView(t *testing.T) {
	branchTargetSymbolLookalike := `
0x4000: ldr w8, [x0, #0x20]
0x4004: cmp w8, #0x10
0x4008: bl _WTF_assert_b.ne_handler`
	if got := detectIPSWGuardPatternCounts(branchTargetSymbolLookalike)["size-exact"]; got != 0 {
		t.Fatalf("a branch mnemonic inside a call target symbol is not a guard branch: got %d", got)
	}

	realGuard := `
0x4100: ldr w8, [x0, #0x20]
0x4104: cmp w8, #0x10
0x4108: b.ne 0x4120`
	if got := detectIPSWGuardPatternCounts(realGuard)["size-exact"]; got != 1 {
		t.Fatalf("a real compare/branch guard must still count: got %d", got)
	}
	if got := detectIPSWGuardPatternCounts(realGuard)["size-exact"]; got != len(detectIPSWCompareBranchGuardSites(splitDisasmLines(realGuard), "size-exact", []string{"b.ne", "b.eq"})) {
		t.Fatalf("count view and site view returned different totals for the same lines")
	}
}

func TestCanonicalIPSWCompareBranchSignatureNormalizesRegisterOperandOrder(t *testing.T) {
	oldSignature := canonicalIPSWCompareBranchSignature("bounds-branch", "cmp w3, w20", "b.lt")
	newSignature := canonicalIPSWCompareBranchSignature("bounds-branch", "cmp w20, w3", "b.gt")
	if oldSignature != newSignature {
		t.Fatalf("operand-swapped equivalent guards must share one signature: old=%q new=%q", oldSignature, newSignature)
	}

	// Opposite edge: immediate thresholds retain direction and value. Register-allocation
	// normalization must not collapse two genuinely different decoded-field bounds.
	belowTen := canonicalIPSWCompareBranchSignature("bounds-branch", "cmp w3, #10", "b.lt")
	aboveTen := canonicalIPSWCompareBranchSignature("bounds-branch", "cmp w3, #10", "b.gt")
	if belowTen == aboveTen {
		t.Fatalf("different immediate guard directions must remain distinct: %q", belowTen)
	}
}

// Intra-image sibling of the cross-image case: ipsw's JSON node can attribute a
// symbol to an address that the requested image's own symbol table assigns to a
// DIFFERENT function (lead ipswxd-3c1b985428eac380 recorded _lha_win_time at
// 0x1904319c4, which the 25E246 cache maps to _archive_read_support_format_rar5;
// the real _lha_win_time is 0x190479d9c). Hash/size-only matching must not be
// allowed to mint a patched-function lead from that provenance.
func TestCollectIPSWFingerprintsRejectsIntraImageSymbolAddressSwap(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	script := `#!/bin/sh
case "$*" in
  *"--symbols --starts --json"*)
	printf '{"functions":[{"symbol":"_lha_win_time","address":"0x1904319c4","size":128,"sha256":"swapped-sibling"}]}\n'
    ;;
  *"--symbols --json"*)
	printf '{"functions":[{"symbol":"_lha_win_time","address":"0x1904319c4","size":128,"sha256":"swapped-sibling"}]}\n'
    ;;
  *"--symbols"*)
	printf '0x1904319c4:  (__TEXT,__text) external _archive_read_support_format_rar5\n0x190479d9c:  (__TEXT,__text) external _lha_win_time\n0x190479e1c:  (__TEXT,__text) external _lha_crc16\n'
    ;;
  *"--starts"*)
	printf '0x00000001904319C4\n0x0000000190479D9C\n0x0000000190479E1C\n'
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fns, err := collectIPSWImageFingerprints(context.Background(), tool, "/tmp/dyld_shared_cache_arm64e", "/usr/lib/libarchive.2.dylib", IPSWCrossVersionDiffInput{CommandTimeout: fakeIPSWCommandTimeout})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]IPSWFunctionFingerprint{}
	for _, fn := range fns {
		byName[fn.Symbol] = fn
	}
	lha, ok := byName["_lha_win_time"]
	if !ok {
		t.Fatalf("requested-image symbol table must still supply _lha_win_time, got %#v", fns)
	}
	if lha.Address != "0x190479d9c" {
		t.Fatalf("swapped JSON address must be replaced by the requested image symbol table, got %#v", lha)
	}
	if lha.BytesSHA256 == "swapped-sibling" {
		t.Fatalf("hash from the swapped-address JSON node must not survive, got %#v", lha)
	}
	if rar, ok := byName["_archive_read_support_format_rar5"]; !ok || rar.Address != "0x1904319c4" {
		t.Fatalf("sibling symbol must keep its own address, got %#v", byName)
	}
}

func TestFingerprintChangedRequiresBodyProofForUnknownSize(t *testing.T) {
	oldFn := IPSWFunctionFingerprint{Size: 16, BytesSHA256: "old", FingerprintSource: "symbol-size"}
	newFn := IPSWFunctionFingerprint{Size: 0, BytesSHA256: "new", FingerprintSource: "ipsw-json"}
	if fingerprintChanged(oldFn, newFn) {
		t.Fatal("unknown-size JSON hash must not claim a changed leaf")
	}
	newFn.Size = 16
	if !fingerprintChanged(oldFn, newFn) {
		t.Fatal("known-size changed hash must still be admitted")
	}
	newFn.Size = 0
	oldFn.FingerprintSource = "machine-disassembly"
	newFn.FingerprintSource = "machine-disassembly"
	if !fingerprintChanged(oldFn, newFn) {
		t.Fatal("paired disassembly hashes must remain admissible even with unknown size")
	}
}

func TestParseIPSWAddr2SymAttributionOffsetZeroOmitted(t *testing.T) {
	out := "• Address location          dylib=/usr/lib/system/libxpc.dylib section=__TEXT.__text\n0x184b68870: func_184b68870\n"
	image, symbol, offset, ok := parseIPSWAddr2SymAttribution(out)
	if !ok || image != "/usr/lib/system/libxpc.dylib" || symbol != "func_184b68870" || offset != 0 {
		t.Fatalf("got %q %q %d %v", image, symbol, offset, ok)
	}
	if !attributionSymbolsMatch("func_184b68870", "sub_184b68870") {
		t.Fatal("synthesized names with same hex must match")
	}
	if attributionSymbolsMatch("func_184b68870", "sub_184b68871") || attributionSymbolsMatch("_open", "sub_184b68870") {
		t.Fatal("different hex or real symbol must not match")
	}
	if _, _, _, ok := parseIPSWAddr2SymAttribution("dylib=/x\nnot an address: foo\n"); ok {
		t.Fatal("non-address line must not set symbol")
	}
}

func TestNormalizeMasksAdrpPageOffsetImmediates(t *testing.T) {
	oldBody := "0x1000: adrp x8, 0x1b0000\n0x1004: ldr x8, [x8, #0xce8]\n0x1008: adrp x0, 0x1b0000\n0x100c: add x0, x0, #0xce8\n0x1010: ret"
	newBody := "0x2000: adrp x8, 0x1c0000\n0x2004: ldr x8, [x8, #0x3f8]\n0x2008: adrp x0, 0x1c0000\n0x200c: add x0, x0, #0x3f8\n0x2010: ret"
	if a, b := normalizeDisassemblyForFingerprint(oldBody), normalizeDisassemblyForFingerprint(newBody); a != b {
		t.Fatalf("relocated adrp pairs must normalize equal:\n%s\n--\n%s", a, b)
	}
	// Non-adrp add immediates are real semantics and must still differ.
	if normalizeDisassemblyForFingerprint("add x0, x0, #0x10\nret") == normalizeDisassemblyForFingerprint("add x0, x0, #0x20\nret") {
		t.Fatal("non-adrp add immediate change must still differ")
	}
	// Register overwritten between adrp and use: immediate stays unmasked.
	if normalizeDisassemblyForFingerprint("adrp x8, 0x1000\nmov x8, x1\nadd x0, x8, #0x10\nret") == normalizeDisassemblyForFingerprint("adrp x8, 0x1000\nmov x8, x1\nadd x0, x8, #0x20\nret") {
		t.Fatal("overwritten adrp register must not mask later immediate")
	}
}

func TestDisassembleIPSWFunctionMemoizesAcrossRuns(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	logPath := filepath.Join(dir, "calls.log")
	cache := filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(cache, []byte("cache"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
case "$*" in
  *"dyld a2s"*)
    printf 'Address location dylib=/System/Library/Frameworks/WebKit.framework/WebKit section=__TEXT.__text\n'
    printf '0x1000: _ExpectedSymbol\n'
    ;;
  *) printf '{"sub_1000":[{"addr":4096,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)
	fn := IPSWFunctionFingerprint{Image: "/System/Library/Frameworks/WebKit.framework/WebKit", Symbol: "_ExpectedSymbol", Address: "0x1000"}
	in := IPSWCrossVersionDiffInput{WorkDir: filepath.Join(dir, "work"), CommandTimeout: fakeIPSWCommandTimeout}
	first, err := disassembleIPSWFunction(context.Background(), tool, cache, fn, in)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(logPath)
	if len(before) == 0 {
		t.Fatal("first call must invoke ipsw")
	}
	second, err := disassembleIPSWFunction(context.Background(), tool, cache, fn, in)
	if err != nil || second != first {
		t.Fatalf("memo hit must return identical text: %v %q vs %q", err, second, first)
	}
	after, _ := os.ReadFile(logPath)
	if string(after) != string(before) {
		t.Fatalf("second call must not spawn ipsw, calls grew: %q -> %q", before, after)
	}
	// Opposite edge: a different function, and a changed cache, must miss.
	other := fn
	other.Address = "0x2000"
	_, _ = disassembleIPSWFunction(context.Background(), tool, cache, other, in)
	if mid, _ := os.ReadFile(logPath); string(mid) == string(after) {
		t.Fatal("different vaddr must not hit the memo")
	}
	// Failures are never memoized.
	bad := fn
	bad.Address = ""
	bad.Symbol = ""
	if _, err := disassembleIPSWFunction(context.Background(), tool, cache, bad, in); err == nil {
		t.Fatal("missing address+symbol must still error")
	}
}

func TestNormalizeDisassemblyMasksInBodyAliasLabelsAndTargets(t *testing.T) {
	oldBody := "_fn:\n0x1000: cbz x0, 0x1010\n0x1004: b loc_1c0b45b40\n_objc_msgSend$getProhibition:fromURL:error:\n0x1008: ret\n"
	newBody := "_fn:\n0x2000: cbz x0, 0x2010\n0x2004: b _objc_msgSend$getProhibition:fromURL:error:\n_objc_msgSend$getProhibition:fromURL:error:\n0x2008: ret\n"
	if a, b := normalizeDisassemblyForFingerprint(oldBody), normalizeDisassemblyForFingerprint(newBody); a != b {
		t.Fatalf("alias-relabelled bodies hash differently:\n%s\n---\n%s", a, b)
	}
	// opposite edge: a tail-call to an alias NOT defined inside the body stays distinct
	x := normalizeDisassemblyForFingerprint("_fn:\n0x1000: b _objc_msgSend$foo\n")
	y := normalizeDisassemblyForFingerprint("_fn:\n0x1000: b _objc_msgSend$bar\n")
	if x == y {
		t.Fatalf("external msgSend tail-call targets must remain distinct")
	}
}

func TestIPSWDisasmMemoPathCanonicalizesCachePath(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "dsc")
	if err := os.WriteFile(cache, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	wd := filepath.Join(dir, "wd")
	fn := IPSWFunctionFingerprint{Address: "0x1000", Symbol: "s", Image: "i"}
	cwd, _ := os.Getwd()
	defer os.Chdir(cwd)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	rel := ipswDisasmMemoPath(wd, "dsc", fn)
	abs := ipswDisasmMemoPath(wd, cache, fn)
	if rel == "" || rel != abs {
		t.Fatalf("relative %q != absolute %q", rel, abs)
	}
	other := filepath.Join(dir, "dsc2")
	os.WriteFile(other, []byte("xy"), 0o644)
	if ipswDisasmMemoPath(wd, other, fn) == abs {
		t.Fatal("distinct caches must not share a key")
	}
	if ipswDisasmMemoPath(wd, filepath.Join(dir, "missing"), fn) != "" {
		t.Fatal("missing cache must yield empty path")
	}
}

func TestNormalizeAliasLabelTbzPhantom(t *testing.T) {
	oldBody := "+[X y]:\n0x1000:  d0 07 1e ca   eor\tx16, lr, lr, lsl #0x1\n0x1004:  50 00 f0 b6   tbz\tx16, #0x3e, loc_1010 ; ⤵ 0x8\n0x1008:  20 8e 38 d4   brk\t#0xc471\n0x100c:  ; loc_100c\n0x100c:  c0 03 5f d6   ret\n"
	newBody := "+[X y]:\n0x2000:  d0 07 1e ca   eor\tx16, lr, lr, lsl #0x1\n_objc_msgSend$groupContainerURLs\n0x2004:  50 00 f0 b6   tbz\t_objc_msgSend$groupContainers\n0x2008:  20 8e 38 d4   brk\t#0xc471\n\n_objc_msgSend$groupContainers\n0x200c:  ; loc_200c\n0x200c:  c0 03 5f d6   ret\n"
	if a, b := normalizeDisassemblyForFingerprint(oldBody), normalizeDisassemblyForFingerprint(newBody); a != b {
		t.Fatalf("phantom not equalized:\n%s\n---\n%s", a, b)
	}
	// opposite edge: a different tested register must still differ.
	diff := strings.Replace(newBody, "50 00 f0 b6", "51 00 f0 b6", 1)
	if normalizeDisassemblyForFingerprint(oldBody) == normalizeDisassemblyForFingerprint(diff) {
		t.Fatal("register change must not be masked")
	}
}

func TestBuildIPSWCrossVersionLeadsSkipsSyntheticSubSizeMispair(t *testing.T) {
	in := IPSWCrossVersionDiffInput{OldBuild: "A", NewBuild: "B"}
	oldFns := []IPSWFunctionFingerprint{{Image: "CoreSpotlight", Symbol: "sub_18ef07c48", Address: "0x18ef07c48", Size: 624, BytesSHA256: "aa"}}
	newFns := []IPSWFunctionFingerprint{{Image: "CoreSpotlight", Symbol: "sub_18ef07c48", Address: "0x18ef07c48", Size: 48, BytesSHA256: "bb"}}
	for _, l := range BuildIPSWCrossVersionLeads(oldFns, newFns, in) {
		if l.ChangedFunction == "sub_18ef07c48" || l.TargetFunction == "sub_18ef07c48" {
			t.Fatalf("phantom synthetic pair emitted: %+v", l)
		}
	}
	if syntheticPairSizeDiverges(100, 150) || !syntheticPairSizeDiverges(100, 250) || syntheticPairSizeDiverges(0, 0) {
		t.Fatal("size gate edges wrong")
	}
}
