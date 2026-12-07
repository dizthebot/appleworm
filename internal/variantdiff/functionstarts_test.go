package variantdiff

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func spans(entries ...machoFunctionSpan) []machoFunctionSpan { return entries }

// A single changed function inside an otherwise identical table must be named as
// a sub_<vmaddr> disassembly anchor, not swallowed by a whole-file hash marker.
func TestCompareFunctionSpansNamesIsolatedChangedLeaf(t *testing.T) {
	old := spans(
		machoFunctionSpan{Addr: 0x100001000, Size: 64, Hash: "aaaa000000000001"},
		machoFunctionSpan{Addr: 0x100001040, Size: 128, Hash: "aaaa000000000002"},
		machoFunctionSpan{Addr: 0x1000010c0, Size: 32, Hash: "aaaa000000000003"},
	)
	updated := spans(
		machoFunctionSpan{Addr: 0x100001000, Size: 64, Hash: "aaaa000000000001"},
		machoFunctionSpan{Addr: 0x100001040, Size: 128, Hash: "bbbb000000000002"},
		machoFunctionSpan{Addr: 0x1000010c0, Size: 32, Hash: "aaaa000000000003"},
	)
	got := compareFunctionSpans(old, updated)
	if got.ChangedCount != 1 || !got.LeafIsolable || got.RecompileDominated {
		t.Fatalf("expected 1 isolable changed leaf, got %+v", got)
	}
	names := changedFunctionNames(got.Changed, maxReportedChangedFunctions)
	if len(names) != 1 || names[0] != "sub_100001040" {
		t.Fatalf("expected sub_100001040, got %v", names)
	}
}

// Opposite edge: a wholesale rebuild must NOT be reported as a changed leaf.
func TestCompareFunctionSpansMarksRecompileDominated(t *testing.T) {
	old := make([]machoFunctionSpan, 0, 100)
	updated := make([]machoFunctionSpan, 0, 100)
	for i := 0; i < 100; i++ {
		old = append(old, machoFunctionSpan{Addr: uint64(0x100001000 + i*16), Size: 16, Hash: "old" + strings.Repeat("0", 10) + string(rune('a'+i%26)) + strconv.Itoa(i)})
		updated = append(updated, machoFunctionSpan{Addr: uint64(0x100002000 + i*16), Size: 16, Hash: "new" + strings.Repeat("0", 10) + string(rune('a'+i%26)) + strconv.Itoa(i)})
	}
	got := compareFunctionSpans(old, updated)
	if !got.RecompileDominated || got.LeafIsolable {
		t.Fatalf("expected recompile-dominated verdict, got %+v", got)
	}
	if got.ChangedRatio != 1 {
		t.Fatalf("expected ratio 1, got %v", got.ChangedRatio)
	}
}

// Must-still-fail edge: an unchanged pair yields neither a leaf nor a rebuild verdict.
func TestCompareFunctionSpansIdenticalTablesYieldNoChangedFunction(t *testing.T) {
	old := spans(
		machoFunctionSpan{Addr: 0x100001000, Size: 64, Hash: "aaaa000000000001"},
		machoFunctionSpan{Addr: 0x100001040, Size: 128, Hash: "aaaa000000000002"},
	)
	got := compareFunctionSpans(old, old)
	if got.ChangedCount != 0 || got.LeafIsolable || got.RecompileDominated {
		t.Fatalf("expected clean comparison, got %+v", got)
	}
}

// A function that only MOVED must not read as changed: matching is content-keyed.
func TestCompareFunctionSpansIgnoresPureRelocation(t *testing.T) {
	old := spans(machoFunctionSpan{Addr: 0x100001000, Size: 64, Hash: "aaaa000000000001"})
	moved := spans(machoFunctionSpan{Addr: 0x100009000, Size: 64, Hash: "aaaa000000000001"})
	if got := compareFunctionSpans(old, moved); got.ChangedCount != 0 {
		t.Fatalf("relocated-but-identical function must not be changed, got %+v", got)
	}
}

// A 25-function changed set is above the nameable bound and must degrade to the
// rebuild verdict even though its ratio is small.
func TestCompareFunctionSpansRejectsUnnameableChangedSet(t *testing.T) {
	old := make([]machoFunctionSpan, 0, 1000)
	updated := make([]machoFunctionSpan, 0, 1000)
	for i := 0; i < 1000; i++ {
		h := "same" + strconv.Itoa(i)
		old = append(old, machoFunctionSpan{Addr: uint64(0x100001000 + i*16), Size: 16, Hash: h})
		if i < maxNameableChangedFunctions+1 {
			h = "diff" + strconv.Itoa(i)
		}
		updated = append(updated, machoFunctionSpan{Addr: uint64(0x100001000 + i*16), Size: 16, Hash: h})
	}
	got := compareFunctionSpans(old, updated)
	if got.ChangedCount != maxNameableChangedFunctions+1 {
		t.Fatalf("expected %d changed, got %d", maxNameableChangedFunctions+1, got.ChangedCount)
	}
	if got.LeafIsolable || !got.RecompileDominated {
		t.Fatalf("changed set above the nameable bound must not be leaf-isolable, got %+v", got)
	}
}

func word(value uint32) []byte {
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, value)
	return buf
}

// The normalizer must erase PC-relative displacement (BL to a different target)
// but MUST NOT erase a data immediate, which is the semantic change the diff exists to find.
func TestNormalizeARM64PCRelativeMasksBranchesButKeepsDataImmediates(t *testing.T) {
	blNear := word(0x94000004) // bl #+0x10
	blFar := word(0x94001234)  // bl #+0x48d0
	if string(normalizeARM64PCRelative(blNear)) != string(normalizeARM64PCRelative(blFar)) {
		t.Fatal("BL displacement must be masked")
	}
	adrpLow := word(0x90000008)  // adrp x8, #page0
	adrpHigh := word(0xb0001a08) // adrp x8, far page, immlo set
	if string(normalizeARM64PCRelative(adrpLow)) != string(normalizeARM64PCRelative(adrpHigh)) {
		t.Fatal("ADRP immhi/immlo must be masked")
	}
	addOne := word(0x91000400) // add x0, x0, #1
	addTwo := word(0x91000800) // add x0, x0, #2
	if string(normalizeARM64PCRelative(addOne)) == string(normalizeARM64PCRelative(addTwo)) {
		t.Fatal("data immediates must survive normalization")
	}
	movz := word(0xd2800020) // mov x0, #1
	if string(normalizeARM64PCRelative(movz)) != string(movz) {
		t.Fatal("non-PC-relative instruction must pass through unchanged")
	}
}

func TestReadULEB128DecodesMultiByteAndRejectsTruncated(t *testing.T) {
	value, next, ok := readULEB128([]byte{0xe5, 0x8e, 0x26}, 0)
	if !ok || value != 624485 || next != 3 {
		t.Fatalf("uleb decode failed: value=%d next=%d ok=%v", value, next, ok)
	}
	if _, _, ok := readULEB128([]byte{0x80}, 0); ok {
		t.Fatal("truncated ULEB128 must not decode")
	}
}

func TestDecodeFunctionStartsAccumulatesDeltasAndStopsAtTerminator(t *testing.T) {
	got := decodeFunctionStarts([]byte{0x10, 0x20, 0x00, 0x40}, 0x100000000)
	want := []uint64{0x100000010, 0x100000030}
	if len(got) != len(want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, got)
		}
	}
}

// Host-derived parser check: a real Mach-O compared against itself must parse and
// produce zero changed functions. Skips when no readable Mach-O is available.
func TestStandaloneFunctionSpansSelfComparisonIsClean(t *testing.T) {
	var path string
	for _, candidate := range []string{"/bin/ls", "/bin/cat", "/usr/bin/true"} {
		if _, err := os.Stat(candidate); err == nil {
			if file, err := os.Open(candidate); err == nil {
				file.Close()
				path = candidate
				break
			}
		}
	}
	if path == "" {
		t.Skip("no readable host Mach-O available")
	}
	got, err := standaloneFunctionSpans(path)
	if err != nil {
		t.Skipf("%s: %v", path, err)
	}
	if len(got) == 0 {
		t.Fatalf("%s parsed to zero function spans", path)
	}
	comparison := compareFunctionSpans(got, got)
	if comparison.ChangedCount != 0 || comparison.RecompileDominated {
		t.Fatalf("self comparison of %s must be clean, got %+v", path, comparison)
	}
}

// A non-Mach-O input must error, never silently return an empty clean comparison.
func TestStandaloneFunctionSpansRejectsNonMachO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-macho")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := standaloneFunctionSpans(path); err == nil {
		t.Fatal("expected an error for a non-Mach-O input")
	}
}
