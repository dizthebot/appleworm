package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

func TestRouteKilledFPToBenignCodegenTeachesDiffer(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())
	t.Setenv("APPLEWORM_LEAD_WORK_ROOT", t.TempDir())

	line := routeKilledFPToBenignCodegen(
		"compiler_codegen_phantom",
		"ipsw-cross-version-diff:macos:ipswxd-9a8a8c2d0602b3a9",
		"libarchive.2.dylib:_lzh_read_blocks",
		"compare-chain-to-jump-table lowering only",
	)
	if !strings.Contains(line, "benign_codegen_suppression=added") || !strings.Contains(line, "_lzh_read_blocks") {
		t.Fatalf("router line = %q, want added+symbol", line)
	}
	if !variantdiff.BenignCodegenWatchlistMatch("_lzh_read_blocks", "cmp w8, #3") {
		t.Fatalf("KILLED-FP did not reach the differ suppressor")
	}
}

func TestRetrospectiveThenKilledFPEmitsAddedForExactPair(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())
	// lead workspaces default to cwd-relative work/leads; keep them out of the package dir
	t.Setenv("APPLEWORM_LEAD_WORK_ROOT", t.TempDir())
	lead := "ipsw-cross-version-diff:macos:ipswxd-test"
	symbol := "_ParsePictureBlock"
	_, err := variantdiff.ApplyMissRetrospectiveFix(variantdiff.MissRetrospectiveFixInput{
		Lead:    variantdiff.LeadRef{ID: lead, TargetFunction: symbol},
		Class:   variantdiff.MissClassBenignCodegenFalseNegative,
		Details: "initial classification", AddedBy: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	line := routeKilledFPToBenignCodegen("compiler-codegen-phantom", lead,
		"AudioToolboxCore:"+symbol, "exact bodies match", "26A5388g", "26A5416b")
	if !strings.Contains(line, "benign_codegen_suppression=added") {
		t.Fatalf("same-lead disproof status = %q", line)
	}
	if line := routeKilledFPToBenignCodegen("compiler-codegen-phantom", "other-lead",
		"AudioToolboxCore:"+symbol, "unrelated disproof", "26A5388g", "26A5416b"); !strings.Contains(line, "benign_codegen_suppression=refused") {
		t.Fatalf("cross-lead conflict status = %q", line)
	}
}

func TestRouteKilledFPToBenignCodegenPreservesQualifiedSymbol(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	line := routeKilledFPToBenignCodegen(
		"compiler-codegen-phantom",
		"ipsw-cross-version-diff:macos:qualified-symbol",
		"AppleRAID.kext:AppleLVMGroup::init",
		"compiler-generated retain/release expansion only",
	)
	if !strings.Contains(line, "benign_codegen_suppression=added") || !strings.Contains(line, "AppleLVMGroup::init") {
		t.Fatalf("router line = %q, want added+qualified symbol", line)
	}
	if !variantdiff.BenignCodegenWatchlistMatch("AppleLVMGroup::init", "codegen") {
		t.Fatalf("qualified symbol did not reach the differ suppressor")
	}
	if variantdiff.BenignCodegenWatchlistMatch("init", "codegen") {
		t.Fatalf("qualified symbol must not create a global bare-init suppression")
	}
}

// Opposite edge 1: every OTHER disproof class must stay a pure ledger record.
// A codegen suppressor that fires on input-validated-before-use would hide real
// bounds-check diffs.
func TestRouteKilledFPToBenignCodegenIgnoresOtherClasses(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	for _, class := range []string{"", "unknown", "input-validated-before-use", "oracle-tautology", "same-process-self-boundary", "bogus-class"} {
		if line := routeKilledFPToBenignCodegen(class, "lead", "libarchive.2.dylib:_lzh_read_blocks", "why"); line != "" {
			t.Fatalf("class %q produced %q, want no suppression", class, line)
		}
	}
	if variantdiff.BenignCodegenWatchlistMatch("_lzh_read_blocks", "cmp w8, #3") {
		t.Fatalf("non-codegen classes must not write the suppressor")
	}
}

// Opposite edge 2: missing-artifact test. Without a function in -location there
// is nothing safe to anchor on, so the router must skip rather than suppress an
// entire image.
func TestRouteKilledFPToBenignCodegenSkipsWithoutFunction(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	for _, loc := range []string{"", "libarchive.2.dylib", "libarchive.2.dylib:", "libarchive.2.dylib:*"} {
		line := routeKilledFPToBenignCodegen("compiler-codegen-phantom", "lead", loc, "why")
		if !strings.Contains(line, "benign_codegen_suppression=skipped") {
			t.Fatalf("location %q produced %q, want skipped", loc, line)
		}
	}
	if variantdiff.BenignCodegenWatchlistMatch("libarchive.2.dylib", "any") {
		t.Fatalf("image-wide suppression must never be written")
	}
}

func TestKilledFPBenignCodegenSymbol(t *testing.T) {
	cases := map[string]string{
		"libarchive.2.dylib:_lzh_read_blocks":  "_lzh_read_blocks",
		"AppleRAID.kext:AppleLVMGroup::init":   "AppleLVMGroup::init",
		"  StorageKit:setImage:  ":             "setImage:",
		"libarchive.2.dylib":                   "",
		":functionWithoutBinary":               "",
		"":                                     "",
		"WebCore.framework/WebCore:_ZN3foo1fE": "_ZN3foo1fE",
	}
	for in, want := range cases {
		if got := killedFPBenignCodegenSymbol(in); got != want {
			t.Fatalf("killedFPBenignCodegenSymbol(%q) = %q, want %q", in, got, want)
		}
	}
}
