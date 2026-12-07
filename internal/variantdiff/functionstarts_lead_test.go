package variantdiff

import (
	"context"
	"debug/macho"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// hostMachOForSpanTests returns a readable host Mach-O with a parseable
// LC_FUNCTION_STARTS table, or skips. Derived from the host, never hardcoded to
// a build or component under test.
func hostMachOForSpanTests(t *testing.T) (string, []machoFunctionSpan) {
	t.Helper()
	for _, candidate := range []string{"/bin/ls", "/bin/cat", "/bin/echo", "/usr/bin/true"} {
		got, err := standaloneFunctionSpans(candidate)
		if err == nil && len(got) > 2 {
			return candidate, got
		}
	}
	t.Skip("no readable host Mach-O with function starts")
	return "", nil
}

// mutateOneFunctionBody copies src to dst and flips one byte inside the body of
// the largest function, producing a pair that differs in exactly one leaf.
func mutateOneFunctionBody(t *testing.T, src, dst string, all []machoFunctionSpan) machoFunctionSpan {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("read %s: %v", src, err)
	}
	target := all[0]
	for _, span := range all {
		if span.Size > target.Size {
			target = span
		}
	}
	sliceOffset, image := sliceForArm64(t, src)
	fileOff, ok := vmAddrToFileOffset(image, target.Addr)
	if !ok {
		t.Skipf("no file offset for sub_%x", target.Addr)
	}
	// Flip a byte in the middle of the function body, away from the PC-relative
	// fields the normalizer masks, so the change must register as semantic.
	pos := int(sliceOffset) + int(fileOff) + (target.Size/8)*4
	if pos >= len(raw) {
		t.Skip("mutation offset outside file")
	}
	raw[pos] ^= 0xff
	if err := os.WriteFile(dst, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	return target
}

func sliceForArm64(t *testing.T, path string) (int64, *macho.File) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Skipf("open %s: %v", path, err)
	}
	t.Cleanup(func() { file.Close() })
	if fat, fatErr := macho.NewFatFile(file); fatErr == nil {
		for _, arch := range fat.Arches {
			if arch.Cpu == macho.CpuArm64 {
				return int64(arch.Offset), arch.File
			}
		}
		t.Skip("no arm64 slice")
	}
	thin, err := macho.NewFile(file)
	if err != nil {
		t.Skipf("parse %s: %v", path, err)
	}
	return 0, thin
}

func stageComponentPair(t *testing.T, image, oldSrc, newSrc string) (string, string) {
	t.Helper()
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
	}
	for cache, src := range map[string]string{oldCache: oldSrc, newCache: newSrc} {
		dst := filepath.Join(componentTreeDirFromCachePath(cache), image)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return oldCache, newCache
}

func modifiedLeadForPair(t *testing.T, image, oldCache, newCache string) LeadRef {
	t.Helper()
	leads := collectModifiedSurfaceBinaryInventoryLeads(context.Background(), oldCache, newCache, nil, nil, IPSWCrossVersionDiffInput{
		Platform:     "macos",
		OldVersion:   "26.3.2",
		NewVersion:   "26.4",
		OldBuild:     "25D2140",
		NewBuild:     "25E246",
		TargetImages: []string{image},
		MaxLeads:     10,
	})
	if len(leads) != 1 {
		t.Fatalf("expected one modified component lead, got %d", len(leads))
	}
	return leads[0]
}

// A stripped standalone pair differing in exactly one function must name that
// function as the changed leaf, satisfying the "binary:function" required artifact.
func TestModifiedSurfaceBinaryLeadNamesFunctionLeafForStrippedPair(t *testing.T) {
	src, allSpans := hostMachOForSpanTests(t)
	mutated := filepath.Join(t.TempDir(), "mutated")
	target := mutateOneFunctionBody(t, src, mutated, allSpans)

	image := "/usr/sbin/fixture-component"
	oldCache, newCache := stageComponentPair(t, image, src, mutated)
	lead := modifiedLeadForPair(t, image, oldCache, newCache)

	if lead.Metadata["function_starts_status"] != "leaf-isolable" {
		t.Fatalf("expected leaf-isolable, got %q (changed=%s ratio=%s)", lead.Metadata["function_starts_status"], lead.Metadata["changed_function_count"], lead.Metadata["changed_function_ratio"])
	}
	if lead.Metadata["target_function_source"] != "function-starts-body-hash" {
		t.Fatalf("expected function-starts target source, got %q", lead.Metadata["target_function_source"])
	}
	wanted := "sub_" + strconv.FormatUint(target.Addr, 16)
	if lead.TargetFunction != wanted {
		t.Fatalf("expected target function %s, got %s (changed=%s)", wanted, lead.TargetFunction, lead.Metadata["changed_functions"])
	}
	if lead.TargetFunction == "standalone_binary_file_hash_diff" {
		t.Fatal("leaf-isolable pair must not degrade to the file-hash marker")
	}
	if lead.Metadata["recompile_dominated"] != "" {
		t.Fatalf("leaf-isolable pair must not be marked recompile-dominated: %#v", lead.Metadata)
	}
	if !strings.Contains(lead.Hypothesis, wanted) {
		t.Fatalf("hypothesis must name the changed leaf, got %q", lead.Hypothesis)
	}
}

// Opposite edge: a pair whose whole-file hash differs but whose every function
// body matches must report no changed code leaf, not a fabricated one.
func TestModifiedSurfaceBinaryLeadReportsNoChangedFunctionForNonTextDelta(t *testing.T) {
	src, _ := hostMachOForSpanTests(t)
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("read %s: %v", src, err)
	}
	// Append trailing bytes: the file hash changes, __TEXT does not.
	padded := filepath.Join(t.TempDir(), "padded")
	if err := os.WriteFile(padded, append(raw, 0x41, 0x56, 0x48, 0x53), 0o755); err != nil {
		t.Fatal(err)
	}

	image := "/usr/sbin/fixture-component"
	oldCache, newCache := stageComponentPair(t, image, src, padded)
	leads := collectModifiedSurfaceBinaryInventoryLeads(context.Background(), oldCache, newCache, nil, nil, IPSWCrossVersionDiffInput{
		Platform: "macos", OldVersion: "26.3.2", NewVersion: "26.4", OldBuild: "25D2140", NewBuild: "25E246", TargetImages: []string{image},
	})
	if len(leads) != 0 {
		t.Fatalf("non-code file delta must not emit a changed-leaf lead: %+v", leads)
	}
}

// Must-still-degrade edge: an unparseable pair keeps the file-hash marker and
// records why, instead of asserting a leaf it cannot back.
func TestModifiedSurfaceBinaryLeadDegradesWhenFunctionStartsUnavailable(t *testing.T) {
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
	}
	image := "/usr/sbin/fixture-component"
	for cache, body := range map[string][]byte{
		oldCache: {0xcf, 0xfa, 0xed, 0xfe, 1},
		newCache: {0xcf, 0xfa, 0xed, 0xfe, 2},
	} {
		dst := filepath.Join(componentTreeDirFromCachePath(cache), image)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	lead := modifiedLeadForPair(t, image, oldCache, newCache)
	if lead.Metadata["function_starts_status"] != "unavailable" {
		t.Fatalf("expected unavailable, got %q", lead.Metadata["function_starts_status"])
	}
	if lead.Metadata["function_starts_error"] == "" {
		t.Fatal("unavailable comparison must record why")
	}
	if lead.TargetFunction != "standalone_binary_file_hash_diff" {
		t.Fatalf("unparseable pair must keep the file-hash marker, got %s", lead.TargetFunction)
	}
	if lead.Metadata["changed_function_count"] != "" {
		t.Fatal("unavailable comparison must not publish a changed-function count")
	}
}

func TestRecompileDominatedLeadPublishesCStringDeltaAndNextOracle(t *testing.T) {
	candidate := modifiedSurfaceBinaryCandidate{
		Image:               "/usr/sbin/cupsd",
		FunctionSpans:       &functionSpanComparison{OldCount: 390, NewCount: 390, ChangedCount: 275, ChangedRatio: 0.7051, RecompileDominated: true},
		CStringAdded:        []string{`Printer name too long (%zu chars, max 127): "%s"`, "sanitize_ipp_text() called with invalid arguments for printer-info"},
		CStringRemoved:      []string{"%254[^:]"},
		CStringAddedCount:   2,
		CStringRemovedCount: 1,
	}
	lead := modifiedSurfaceBinaryLead(candidate, IPSWCrossVersionDiffInput{
		Platform: "macos", OldVersion: "26.5.2", NewVersion: "26.6", OldBuild: "25F84", NewBuild: "25G72",
	})
	if lead.Metadata["cstring_added_count"] != "2" || lead.Metadata["cstring_removed_count"] != "1" {
		t.Fatalf("expected exact cstring counts, got added=%q removed=%q", lead.Metadata["cstring_added_count"], lead.Metadata["cstring_removed_count"])
	}
	if !strings.Contains(lead.Metadata["cstring_added"], "sanitize_ipp_text() called with invalid arguments for printer-info") {
		t.Fatalf("expected persisted added strings, got %q", lead.Metadata["cstring_added"])
	}
	if strings.Contains(lead.Hypothesis, "build-bounded terminal") {
		t.Fatalf("non-empty cstring delta must not be terminal: %s", lead.Hypothesis)
	}
	if !strings.Contains(lead.Hypothesis, "__cstring") || !strings.Contains(lead.Hypothesis, "Printer name too long") {
		t.Fatalf("hypothesis must direct the next oracle to the cstring delta: %s", lead.Hypothesis)
	}
}

func TestRecompileDominatedLeadWithEmptyCStringDeltaRemainsTerminal(t *testing.T) {
	candidate := modifiedSurfaceBinaryCandidate{
		Image:         "/usr/sbin/cupsd",
		FunctionSpans: &functionSpanComparison{OldCount: 390, NewCount: 390, ChangedCount: 275, ChangedRatio: 0.7051, RecompileDominated: true},
	}
	lead := modifiedSurfaceBinaryLead(candidate, IPSWCrossVersionDiffInput{
		Platform: "macos", OldVersion: "26.3.2", NewVersion: "26.4", OldBuild: "25D2140", NewBuild: "25E246",
	})
	if lead.Metadata["cstring_added_count"] != "0" || lead.Metadata["cstring_removed_count"] != "0" {
		t.Fatalf("expected explicit empty cstring delta, got %#v", lead.Metadata)
	}
	if !strings.Contains(lead.Hypothesis, "build-bounded terminal") {
		t.Fatalf("empty cstring delta must preserve terminal verdict: %s", lead.Hypothesis)
	}
}
