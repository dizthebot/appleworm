package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// A release can ship two builds of one version (full installer + ipsw). The chain lists the
// newest first, so every pair resolver returned the FIRST entry even when only the second one
// had staged kernelcaches. Kernel-input paths must prefer the entry whose kernel inputs are
// staged; dyld/userspace resolution keeps chain order.

const (
	kpVersion      = "27.2"
	kpFirstBuild   = "26B123" // chain order first, dyld staged only
	kpSecondBuild  = "26B118" // kernel staged
	kpPriorVersion = "27.0.1"
	kpPriorBuild   = "26A434"
	kpKext         = "com.apple.driver.CoreStorage"
	kpKextNoLine   = "com.apple.driver.NotInArtifact"
	kpKextZero     = "com.apple.driver.CoreStorageFsck"
	kpArtifactRel  = "work/variant-kernel/diff/26A434__26B118.txt"
)

func kpSetup(t *testing.T, stageKernel ...string) string {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "macos_variant_targets.json")
	writeTestFile(t, manifest, `[
		{"version":"27.2","build":"26B123","source_type":"full-installer"},
		{"version":"27.2","build":"26B118","source_type":"ipsw"},
		{"version":"27.0.1","build":"26A434","source_type":"ipsw"}
	]`)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	t.Chdir(dir)
	for _, build := range stageKernel {
		writeTestMachOARM64(t, filepath.Join(dir, "work", "variant-kernel", build, "kernelcache.release.fake"))
	}
	return dir
}

func kpRow() intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-99001",
		AdvisoryURL:     "https://support.apple.com/en-us/000001",
		ReleaseName:     "macOS Golden Gate 27.2",
		Product:         "macOS",
		Version:         kpVersion,
		Component:       "CoreStorage",
		Category:        "memory-corruption",
		VulnClass:       "kernel memory corruption",
		Status:          "needs-diff",
		StatusSubstatus: "missing-version-cache",
		Priority:        120,
		TargetImages:    []string{kpKext},
		LeadKey:         "apple-cve-cve-2026-99001-macos-27-2-corestorage",
	}
}

func TestKernelPairPrefersKernelStagedSameVersionEntry(t *testing.T) {
	kpSetup(t, kpSecondBuild, kpPriorBuild)
	row := kpRow()
	if !appleCVEVariantKernelInputsReady(row) {
		t.Fatal("kernel readiness must see the second same-version build as the staged one")
	}
	curVer, curBuild, priorVer, priorBuild := appleCVEMacOSKernelBuildPairForVersion(kpVersion)
	if curVer != kpVersion || curBuild != kpSecondBuild || priorVer != kpPriorVersion || priorBuild != kpPriorBuild {
		t.Fatalf("kernel pair=%s/%s %s/%s, want %s/%s %s/%s", curVer, curBuild, priorVer, priorBuild, kpVersion, kpSecondBuild, kpPriorVersion, kpPriorBuild)
	}
	old, newer, ok := appleCVEMacOSKernelAdjacentBuildPair(kpVersion)
	if !ok || old != kpPriorBuild || newer != kpSecondBuild {
		t.Fatalf("kernel adjacent pair=%s,%s,%v", old, newer, ok)
	}
	intent, ok := appleCVEKernelVariantDiffIntentForRow(row)
	if !ok || intent.NewBuild != kpSecondBuild || intent.OldBuild != kpPriorBuild || filepath.ToSlash(intent.Artifact) != kpArtifactRel {
		t.Fatalf("intent=%+v ok=%v, want %s->%s artifact %s", intent, ok, kpPriorBuild, kpSecondBuild, kpArtifactRel)
	}
	_, evidence, ok := appleCVEAutoMapTarget(func() intelligence.AppleCVEMatrixRow { r := kpRow(); r.StatusSubstatus = ""; return r }())
	if !ok || !strings.Contains(evidence, "build="+kpSecondBuild) || !strings.Contains(evidence, "prior="+kpPriorBuild) ||
		!strings.Contains(evidence, "(build dirs "+kpPriorBuild+" vs "+kpSecondBuild+")") {
		t.Fatalf("auto-map evidence must name the kernel-staged pair: ok=%v %q", ok, evidence)
	}
}

func TestKernelPairUnchangedWhenNoSameVersionEntryIsKernelReady(t *testing.T) {
	kpSetup(t, kpPriorBuild) // only the old side staged
	if appleCVEVariantKernelInputsReady(kpRow()) {
		t.Fatal("no ready same-version build: readiness must stay false")
	}
	for name, got := range map[string][4]string{
		"kernel": func() [4]string {
			a, b, c, d := appleCVEMacOSKernelBuildPairForVersion(kpVersion)
			return [4]string{a, b, c, d}
		}(),
	} {
		a, b, c, d := appleCVEMacOSVersionBuildPairForVersion(kpVersion)
		if got != [4]string{a, b, c, d} {
			t.Fatalf("%s pair=%v diverged from chain-order pair %v", name, got, [4]string{a, b, c, d})
		}
	}
	o1, n1, ok1 := appleCVEMacOSKernelAdjacentBuildPair(kpVersion)
	o2, n2, ok2 := appleCVEMacOSAdjacentVariantBuildPair(kpVersion)
	if o1 != o2 || n1 != n2 || ok1 != ok2 || n1 != kpFirstBuild {
		t.Fatalf("kernel adjacent=%s,%s,%v chain-order=%s,%s,%v want first-entry %s", o1, n1, ok1, o2, n2, ok2, kpFirstBuild)
	}
}

func TestKernelPairDoesNotChangeDyldResolution(t *testing.T) {
	kpSetup(t, kpSecondBuild, kpPriorBuild)
	old, newer, ok := appleCVEMacOSAdjacentVariantBuildPair(kpVersion)
	if !ok || old != kpPriorBuild || newer != kpFirstBuild {
		t.Fatalf("dyld adjacent pair=%s,%s,%v must stay chain-order %s", old, newer, ok, kpFirstBuild)
	}
	_, cur, _, prior := appleCVEMacOSVersionBuildPairForVersion(kpVersion)
	if cur != kpFirstBuild || prior != kpPriorBuild {
		t.Fatalf("version/build pair=%s,%s must stay chain-order", cur, prior)
	}
}

const kpArtifact = `# appleworm-kernel-variant-diff
# platform=macos pair=26A434__26B118 old_version=27.0.1 new_version=27.2
# source_rev=0000 elapsed_sec=1.0
KERNEL_FUNC_DIFF_SYMBOLIZED=1 old_symbol_filesets=2 new_symbol_filesets=2
# XNU-CORE FUNC-DIFF com.apple.driver.CoreStorage: anchors=1680 changed=3 bti_noise=0 ambiguous=0 semantic=3
XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.driver.CoreStorage
XNU_CORE_FUNC_SEMANTIC=3
XNU_CORE_FUNC_BTI_NOISE=0
XNU_CORE_FUNC_CODEGEN_CONTAMINATED=0
+320 2084->2404 CoreStorage __ZN19CoreStoragePhysical10readHeaderEv funcs=1->1
+16 1540->1556 CoreStorage __ZN19CoreStoragePhysical5startEP9IOService funcs=1->1
-4 184->180 CoreStorage __ZN19CoreStoragePhysical4initEP12OSDictionary funcs=1->1
# XNU-CORE FUNC-DIFF com.apple.driver.CoreStorageFsck: anchors=205 changed=0 bti_noise=0 ambiguous=0 semantic=0
XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.driver.CoreStorageFsck
XNU_CORE_FUNC_SEMANTIC=0
XNU_CORE_FUNC_BTI_NOISE=0
XNU_CORE_FUNC_CODEGEN_CONTAMINATED=0
# XNU-CORE FUNC-DIFF com.apple.driver.DCPAVFamilyProxy: anchors=804 changed=1 bti_noise=0 ambiguous=0 semantic=1
XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.driver.DCPAVFamilyProxy
XNU_CORE_FUNC_SEMANTIC=1
+412 160->572 DCPAVFamilyProxy __ZN18DCPAVSACController29_selectAggressorIndexOccurredEP20IOAVAsyncEventSource funcs=1->1
`

func kpJoinFixture(t *testing.T, artifact string, row intelligence.AppleCVEMatrixRow) (*adjFixture, autoDiffJoinAppleCVEsResult) {
	t.Helper()
	f := newAdjFixture(t, row)
	writeTestFile(t, filepath.Join(f.dir, "macos_variant_targets.json"), `[
		{"version":"27.2","build":"26B123","source_type":"full-installer"},
		{"version":"27.2","build":"26B118","source_type":"ipsw"},
		{"version":"27.0.1","build":"26A434","source_type":"ipsw"}
	]`)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(f.dir, "macos_variant_targets.json"))
	writeTestMachOARM64(t, filepath.Join(f.dir, "work", "variant-kernel", kpSecondBuild, "kernelcache.release.fake"))
	writeTestMachOARM64(t, filepath.Join(f.dir, "work", "variant-kernel", kpPriorBuild, "kernelcache.release.fake"))
	if artifact != "" {
		writeTestFile(t, filepath.Join(f.dir, filepath.FromSlash(kpArtifactRel)), artifact)
	}
	if err := os.MkdirAll(filepath.Join(f.dir, filepath.FromSlash(adjLeadsRel)), 0o755); err != nil {
		t.Fatal(err)
	}
	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	return f, result
}

func TestAutoDiffJoinJoinsKernelRowToSemanticKextDiff(t *testing.T) {
	row := kpRow()
	f, result := kpJoinFixture(t, kpArtifact, row)
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{row.LeadKey}) {
		t.Fatalf("joined=%v skipped=%+v", got, result.Skipped)
	}
	got := f.row(row.LeadKey)
	if got.Status != "diffed" {
		t.Fatalf("status=%q", got.Status)
	}
	ev := adjParseEvidence(t, got.DiffEvidence)
	if ev["KERNEL_DIFF_ARTIFACT"] != kpArtifactRel {
		t.Fatalf("evidence must name the artifact: %q", got.DiffEvidence)
	}
	for _, fn := range []string{"__ZN19CoreStoragePhysical10readHeaderEv", "__ZN19CoreStoragePhysical5startEP9IOService", "__ZN19CoreStoragePhysical4initEP12OSDictionary"} {
		if !strings.Contains(ev["KERNEL_CHANGED_FUNCTIONS"], fn) {
			t.Fatalf("evidence lacks changed function %s: %q", fn, got.DiffEvidence)
		}
	}
	if strings.Contains(got.DiffEvidence, "selectAggressorIndex") {
		t.Fatalf("another kext's function leaked into the evidence: %q", got.DiffEvidence)
	}
	if ev["KERNEL_SEMANTIC"] != kpKext+"=3" || ev["MATCHED_IMAGES"] != kpKext {
		t.Fatalf("evidence=%q", got.DiffEvidence)
	}
}

func TestAutoDiffJoinKernelRowSemanticZeroDoesNotJoin(t *testing.T) {
	row := kpRow()
	row.TargetImages = []string{kpKextZero}
	f, result := kpJoinFixture(t, kpArtifact, row)
	if len(result.Joined) != 0 {
		t.Fatalf("semantic=0 must not join: %+v", result.Joined)
	}
	if reason := adjSkipReason(t, result, row.LeadKey); reason != autoDiffJoinSkipKernelNoSemantic {
		t.Fatalf("skip reason=%q, want %q", reason, autoDiffJoinSkipKernelNoSemantic)
	}
	if st := f.row(row.LeadKey).Status; st != "needs-diff" {
		t.Fatalf("row mutated: %q", st)
	}
}

func TestAutoDiffJoinKernelRowMissingKextLineDoesNotJoin(t *testing.T) {
	row := kpRow()
	row.TargetImages = []string{kpKextNoLine}
	_, result := kpJoinFixture(t, kpArtifact, row)
	if len(result.Joined) != 0 {
		t.Fatalf("missing kext line must not join: %+v", result.Joined)
	}
	if reason := adjSkipReason(t, result, row.LeadKey); reason != autoDiffJoinSkipKernelNoKextLine {
		t.Fatalf("skip reason=%q, want %q", reason, autoDiffJoinSkipKernelNoKextLine)
	}
}

func TestAutoDiffJoinKernelRowMissingArtifactDoesNotJoin(t *testing.T) {
	row := kpRow()
	f, result := kpJoinFixture(t, "", row)
	if len(result.Joined) != 0 {
		t.Fatalf("missing artifact must not join: %+v", result.Joined)
	}
	if reason := adjSkipReason(t, result, row.LeadKey); reason != autoDiffJoinSkipKernelNoArtifact {
		t.Fatalf("skip reason=%q, want %q", reason, autoDiffJoinSkipKernelNoArtifact)
	}
	if st := f.row(row.LeadKey).Status; st != "needs-diff" {
		t.Fatalf("row mutated: %q", st)
	}
}

func TestAutoDiffJoinKernelRowRejectsArtifactWithoutMagic(t *testing.T) {
	row := kpRow()
	_, result := kpJoinFixture(t, strings.Replace(kpArtifact, appleCVEKernelArtifactMagic, "# something-else", 1), row)
	if len(result.Joined) != 0 {
		t.Fatalf("non-kernel-diff artifact must not join: %+v", result.Joined)
	}
	if reason := adjSkipReason(t, result, row.LeadKey); reason != autoDiffJoinSkipKernelArtifactInvalid {
		t.Fatalf("skip reason=%q", reason)
	}
}

func TestAutoDiffJoinKernelRowDryRunWritesNothing(t *testing.T) {
	row := kpRow()
	f := newAdjFixture(t, row)
	manifest := filepath.Join(f.dir, "m.json")
	writeTestFile(t, manifest, `[{"version":"27.2","build":"26B123"},{"version":"27.2","build":"26B118"},{"version":"27.0.1","build":"26A434"}]`)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestMachOARM64(t, filepath.Join(f.dir, "work", "variant-kernel", kpSecondBuild, "kernelcache.release.fake"))
	writeTestMachOARM64(t, filepath.Join(f.dir, "work", "variant-kernel", kpPriorBuild, "kernelcache.release.fake"))
	writeTestFile(t, filepath.Join(f.dir, filepath.FromSlash(kpArtifactRel)), kpArtifact)
	if err := os.MkdirAll(filepath.Join(f.dir, filepath.FromSlash(adjLeadsRel)), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := f.opts()
	opts.DryRun = true
	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Joined) != 1 || len(result.Joined[0].ChangedFunctions[kpKext]) != 3 {
		t.Fatalf("dry-run joined=%+v", result.Joined)
	}
	if st := f.row(row.LeadKey).Status; st != "needs-diff" {
		t.Fatalf("dry-run wrote: %q", st)
	}
}

func TestAppleCVEKernelDiffPairNotBracketing(t *testing.T) {
	dir := t.TempDir()
	old := t.TempDir()
	_ = old
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll("work/variant-kernel/diff", 0o755)
	os.WriteFile("work/variant-kernel/diff/25G76__25G83.txt", []byte("# platform=macos pair=25G76__25G83 old_version=26.6.1 new_version=26.6.2\n"), 0o644)
	os.WriteFile("work/variant-kernel/diff/25F84__25G72.txt", []byte("# platform=macos pair=25F84__25G72 old_version=26.5.2 new_version=26.6\n"), 0o644)
	if got := appleCVEKernelDiffPairNotBracketing("work/variant-kernel/diff/25G76__25G83.txt (image=x)", "26.6"); got == "" {
		t.Fatal("post-fix pair must be refused")
	}
	if got := appleCVEKernelDiffPairNotBracketing("work/variant-kernel/diff/25F84__25G72.txt (image=x)", "26.6"); got != "" {
		t.Fatalf("bracketing pair refused: %s", got)
	}
	if got := appleCVEKernelDiffPairNotBracketing("work/variant-kernel/diff/25F84__25G72.txt", "27"); got != "" {
		t.Fatalf("old 26.5.2 precedes 27: %s", got)
	}
	os.WriteFile("work/variant-kernel/diff/26B5112a__26B118.txt", []byte("# platform=macos pair=26B5112a__26B118 old_version=27.2 new_version=27.2\n"), 0o644)
	if got := appleCVEKernelDiffPairNotBracketing("work/variant-kernel/diff/26B5112a__26B118.txt (image=x)", "27.2"); got != "" {
		t.Fatalf("pre-release old build brackets its own release: %s", got)
	}
	if got := appleCVEKernelDiffPairNotBracketing("work/variant-kernel/diff/missing.txt", "26.6"); got != "" {
		t.Fatal("unreadable artifact is not judged here")
	}
}

// The audit re-validates stored diffed rows against the pair-bracketing predicate, and
// must still pass a row whose pair brackets the fixed release.
func TestAuditFlagsStoredDiffedRowOnPostFixKernelPair(t *testing.T) {
	body := kernelArtifactHeader() + "XNU_CORE_REGION_GREW_TIGHT=6\n+228 76->304 kernel _proc_getexecutablevnode\n"
	run := func(oldVersion string) appleCVEAuditResult {
		dir := t.TempDir()
		wd, _ := os.Getwd()
		defer os.Chdir(wd)
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}
		os.MkdirAll("work/variant-kernel/diff", 0o755)
		os.WriteFile("work/variant-kernel/diff/25G76__25G83.txt", []byte("# platform=macos pair=25G76__25G83 old_version="+oldVersion+" new_version=26.6.2\n"+body), 0o644)
		row := intelligence.AppleCVEMatrixRow{
			LeadKey: "apple-cve-cve-2026-28982-macos-26-6-kernel", CVEID: "CVE-2026-28982",
			Product: "macOS Tahoe", Version: "26.6", Component: "Kernel", Category: "kernel",
			VulnClass: "type confusion", Status: "diffed",
			DiffEvidence: "work/variant-kernel/diff/25G76__25G83.txt (image=com.apple.kernel)",
			TargetImages: []string{"com.apple.kernel"},
		}
		return auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row})
	}
	got := run("26.6.1")
	found := false
	for _, i := range got.Issues {
		if i.Kind == "uncertified-diff" && strings.Contains(i.Detail, "diff-pair-version-mismatch") {
			found = true
		}
	}
	if !found {
		t.Fatalf("post-fix pair not flagged: %+v", got.Issues)
	}
	for _, i := range run("26.5.2").Issues {
		if strings.Contains(i.Detail, "diff-pair-version-mismatch") {
			t.Fatalf("bracketing pair flagged: %+v", i)
		}
	}
}
