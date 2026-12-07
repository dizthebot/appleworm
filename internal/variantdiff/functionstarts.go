package variantdiff

import (
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
)

// Standalone Apple component executables (/usr/sbin/cupsd, /usr/libexec/gamed,
// .xpc helpers, ...) ship FULLY STRIPPED: `nm -m` on the shipping arm64e slice
// of 25D2140 /usr/sbin/cupsd returns exactly one defined symbol,
// __mh_execute_header. Every symbol-name-keyed fingerprint path in this package
// therefore yields zero nameable functions for them, and the modified-component
// lead degrades to a whole-file sha256 marker
// (target_function=standalone_binary_file_hash_diff). That marker can never
// satisfy the variant-diff required artifact ("CVE-specific changed leaf
// (binary:function)"), so those CVE rows re-lease forever with
// failure_class=invalid-command / next_action=retry-later and no progress
// marker ever changes.
//
// LC_FUNCTION_STARTS survives stripping. It gives exact function boundaries
// without any symbol table, so a stripped pair can still be compared at
// function granularity and either (a) name the changed leaves as sub_<vmaddr>
// disassembly anchors, or (b) prove deterministically that the pair is
// recompile-dominated and carries no isolable leaf.

const (
	// maxNameableChangedFunctions bounds a "leaf-isolable" changed set to a
	// triage-sized list. Above this the artifact is a rebuild inventory, not a
	// changed leaf, and naming a first entry would be arbitrary. This single
	// bound is the whole leaf/rebuild predicate; the changed ratio is reported
	// as evidence but never decides, because a small function table makes a high
	// ratio meaningless.
	maxNameableChangedFunctions = 24
	// maxReportedChangedFunctions bounds the metadata list written into a lead.
	maxReportedChangedFunctions = 12
	// lcFunctionStarts is LC_FUNCTION_STARTS; debug/macho surfaces it as raw
	// LoadBytes because it has no typed representation.
	lcFunctionStarts = 0x26
)

// machoFunctionSpan is one LC_FUNCTION_STARTS entry plus a content hash of its
// body, normalized so that pure layout shifts do not read as semantic change.
type machoFunctionSpan struct {
	Addr uint64
	Size int
	Hash string
}

// functionSpanComparison is the deterministic result of comparing two
// LC_FUNCTION_STARTS tables.
type functionSpanComparison struct {
	OldCount           int
	NewCount           int
	ChangedCount       int
	ChangedRatio       float64
	Changed            []machoFunctionSpan
	LeafIsolable       bool
	RecompileDominated bool
}

// compareFunctionSpans reports which NEW-side functions have no byte-identical
// counterpart anywhere on the OLD side. Matching is content-keyed rather than
// address-keyed on purpose: an unchanged function that merely moved must not
// register as changed.
func compareFunctionSpans(oldSpans, newSpans []machoFunctionSpan) functionSpanComparison {
	out := functionSpanComparison{OldCount: len(oldSpans), NewCount: len(newSpans)}
	if len(newSpans) == 0 {
		return out
	}
	oldHashes := make(map[string]int, len(oldSpans))
	for _, span := range oldSpans {
		oldHashes[span.Hash]++
	}
	changed := make([]machoFunctionSpan, 0)
	for _, span := range newSpans {
		if oldHashes[span.Hash] > 0 {
			oldHashes[span.Hash]--
			continue
		}
		changed = append(changed, span)
	}
	sort.SliceStable(changed, func(i, j int) bool {
		if changed[i].Size != changed[j].Size {
			return changed[i].Size > changed[j].Size
		}
		return changed[i].Addr < changed[j].Addr
	})
	out.ChangedCount = len(changed)
	out.Changed = changed
	out.ChangedRatio = float64(len(changed)) / float64(len(newSpans))
	switch {
	case len(changed) == 0:
		// Both tables parsed and every new function has an old twin.
	case len(changed) <= maxNameableChangedFunctions:
		// The changed set is small enough to name every leaf. A ratio guard here
		// would be both redundant and wrong: a wholesale rebuild always blows the
		// count bound (measured 275/390 for 25D2140->25E246 /usr/sbin/cupsd and
		// 9013/12775 for /usr/libexec/gamed), while a small table legitimately
		// produces a high ratio (1 changed of 3 functions is a leaf, not a rebuild).
		out.LeafIsolable = true
	default:
		out.RecompileDominated = true
	}
	return out
}

// changedFunctionNames renders the changed set as sub_<vmaddr> disassembly
// anchors, bounded to a readable list.
func changedFunctionNames(spans []machoFunctionSpan, limit int) []string {
	if limit <= 0 || limit > len(spans) {
		limit = len(spans)
	}
	out := make([]string, 0, limit)
	for _, span := range spans[:limit] {
		out = append(out, fmt.Sprintf("sub_%x", span.Addr))
	}
	return out
}

// standaloneFunctionSpans parses a standalone (non-dyld-cache) Mach-O file and
// returns one span per LC_FUNCTION_STARTS entry for the arm64/arm64e slice,
// falling back to the single slice of a thin file.
func standaloneFunctionSpans(path string) ([]machoFunctionSpan, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	if fat, fatErr := macho.NewFatFile(file); fatErr == nil {
		defer fat.Close()
		for _, arch := range fat.Arches {
			if arch.Cpu != macho.CpuArm64 {
				continue
			}
			return functionSpansFromSlice(file, arch.File, int64(arch.Offset))
		}
		return nil, fmt.Errorf("%s: universal binary has no arm64/arm64e slice", path)
	}

	thin, thinErr := macho.NewFile(file)
	if thinErr != nil {
		return nil, fmt.Errorf("%s: not a Mach-O: %w", path, thinErr)
	}
	defer thin.Close()
	if thin.Cpu != macho.CpuArm64 {
		return nil, fmt.Errorf("%s: cpu %s is not arm64/arm64e", path, thin.Cpu)
	}
	return functionSpansFromSlice(file, thin, 0)
}

// functionSpansFromSlice reads the LC_FUNCTION_STARTS table of one Mach-O slice
// and hashes each function body. sliceOffset is the slice's offset inside a
// universal file (0 for a thin file); all Mach-O file offsets are slice-relative.
func functionSpansFromSlice(reader *os.File, image *macho.File, sliceOffset int64) ([]machoFunctionSpan, error) {
	dataOff, dataSize, ok := functionStartsCommand(image)
	if !ok {
		return nil, fmt.Errorf("no LC_FUNCTION_STARTS load command")
	}
	if dataSize == 0 {
		return nil, fmt.Errorf("empty LC_FUNCTION_STARTS payload")
	}
	payload := make([]byte, dataSize)
	if _, err := reader.ReadAt(payload, sliceOffset+int64(dataOff)); err != nil {
		return nil, fmt.Errorf("read LC_FUNCTION_STARTS payload: %w", err)
	}
	textBase, ok := textSegmentBase(image)
	if !ok {
		return nil, fmt.Errorf("no __TEXT segment")
	}
	addresses := decodeFunctionStarts(payload, textBase)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("LC_FUNCTION_STARTS decoded to zero entries")
	}
	spans := make([]machoFunctionSpan, 0, len(addresses))
	for index, addr := range addresses {
		end := addr + defaultTrailingFunctionSize
		if index+1 < len(addresses) {
			end = addresses[index+1]
		}
		if end <= addr {
			continue
		}
		fileOff, ok := vmAddrToFileOffset(image, addr)
		if !ok {
			continue
		}
		body := make([]byte, int(end-addr))
		if _, err := reader.ReadAt(body, sliceOffset+int64(fileOff)); err != nil {
			continue
		}
		sum := sha256.Sum256(normalizeARM64PCRelative(body))
		spans = append(spans, machoFunctionSpan{
			Addr: addr,
			Size: len(body),
			Hash: hex.EncodeToString(sum[:])[:16],
		})
	}
	if len(spans) == 0 {
		return nil, fmt.Errorf("no function bodies resolved from LC_FUNCTION_STARTS")
	}
	return spans, nil
}

// defaultTrailingFunctionSize bounds the last function, whose end address the
// LC_FUNCTION_STARTS table does not record.
const defaultTrailingFunctionSize = 64

func functionStartsCommand(image *macho.File) (dataOff uint32, dataSize uint32, ok bool) {
	for _, load := range image.Loads {
		raw, isRaw := load.(macho.LoadBytes)
		if !isRaw || len(raw) < 16 {
			continue
		}
		if binary.LittleEndian.Uint32(raw[0:4]) != lcFunctionStarts {
			continue
		}
		return binary.LittleEndian.Uint32(raw[8:12]), binary.LittleEndian.Uint32(raw[12:16]), true
	}
	return 0, 0, false
}

func textSegmentBase(image *macho.File) (uint64, bool) {
	if segment := image.Segment("__TEXT"); segment != nil {
		return segment.Addr, true
	}
	return 0, false
}

func vmAddrToFileOffset(image *macho.File, addr uint64) (uint64, bool) {
	for _, load := range image.Loads {
		segment, isSegment := load.(*macho.Segment)
		if !isSegment || segment.Filesz == 0 {
			continue
		}
		if addr < segment.Addr || addr >= segment.Addr+segment.Memsz {
			continue
		}
		offset := segment.Offset + (addr - segment.Addr)
		if offset >= segment.Offset+segment.Filesz {
			return 0, false
		}
		return offset, true
	}
	return 0, false
}

// decodeFunctionStarts walks the ULEB128 delta stream into absolute vmaddrs.
func decodeFunctionStarts(payload []byte, base uint64) []uint64 {
	out := make([]uint64, 0, len(payload)/2)
	addr := base
	index := 0
	for index < len(payload) {
		delta, next, ok := readULEB128(payload, index)
		if !ok {
			break
		}
		index = next
		if delta == 0 {
			break
		}
		addr += delta
		out = append(out, addr)
	}
	return out
}

func readULEB128(payload []byte, index int) (uint64, int, bool) {
	var result uint64
	var shift uint
	for index < len(payload) {
		b := payload[index]
		index++
		if shift < 64 {
			result |= uint64(b&0x7f) << shift
		}
		shift += 7
		if b&0x80 == 0 {
			return result, index, true
		}
	}
	return 0, index, false
}

// normalizeARM64PCRelative masks ONLY the address-carrying immediate fields of
// PC-relative arm64 instructions, so that a function which merely moved hashes
// the same on both sides. It deliberately leaves every data immediate
// (ADD/SUB/MOV/CMP #imm) intact: those encode semantics, and erasing them would
// hide the very change the diff exists to find. Input that is not a whole
// number of 4-byte words is hashed as-is past the last full word.
func normalizeARM64PCRelative(body []byte) []byte {
	out := make([]byte, len(body))
	copy(out, body)
	for offset := 0; offset+4 <= len(out); offset += 4 {
		word := binary.LittleEndian.Uint32(out[offset : offset+4])
		switch {
		case word&0x1f000000 == 0x10000000:
			// ADR / ADRP: clear immhi (bits 23:5) and immlo (bits 30:29).
			word &= 0x9f00001f
		case word&0x7c000000 == 0x14000000:
			// B / BL: clear imm26.
			word &= 0xfc000000
		case word&0xff000010 == 0x54000000:
			// B.cond: clear imm19.
			word &= 0xff00001f
		case word&0x7e000000 == 0x34000000:
			// CBZ / CBNZ: clear imm19.
			word &= 0xff00001f
		case word&0x7e000000 == 0x36000000:
			// TBZ / TBNZ: clear imm14, keep the bit-position field.
			word &= 0xfff8001f
		default:
			continue
		}
		binary.LittleEndian.PutUint32(out[offset:offset+4], word)
	}
	return out
}
