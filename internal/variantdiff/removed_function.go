package variantdiff

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Old-minus-new (removed-code) lane.
//
// Apple describes a measurable share of memory-safety fixes as "addressed by
// REMOVING the vulnerable code". Those fixes are structurally invisible to a
// differ that enumerates only the NEW side: the vulnerable leaf exists on the
// N-1 side and has no N counterpart, so buildIPSWCrossVersionLeadCandidates
// never forms a pair, emits zero rows, and the pair reads as clean. 113 of the
// 4157 rows in data/intel/cve.db apple_cve_matrix carry that fix description
// (2.7%), and 12 of those were already marked covered/closed by a lane that
// could not physically detect them.
//
// Measured anchor (CVE-2026-64752, both caches staged on the runtime host):
// 25G76 -> 26A428 CoreMedia has 328 old-only symbols / 44 real (__TEXT,__text)
// functions, containing the CVE leaf _parseWarpAtom @ 0x18cf7d4b8,
// _parseWarpInformationAtom @ 0x18cf7dc38, and the parseWarpAtom.atomDispatch
// sub-atom dispatch table, while the sibling
// _parseEquirectangularProjectionBox survives. The 328 -> 44 reduction is what
// the noise filter below reproduces; without it the lane is unrankable.
//
// A removed leaf is a variant-hunt seed, not a finding: the N-1 body is the only
// copy of the deleted primitive, and the actionable question is whether a
// surviving sibling or caller on the N side still carries the same pattern.

const (
	// removedFunctionLeadType is the STRUCTURED lead type downstream scorers,
	// routers, and the yield admission gate key off. Never gate this lane on
	// hypothesis/evidence prose.
	removedFunctionLeadType = "removed_function"
	removedFunctionTag      = "removed-code"

	// removedFunctionBodySizeFloor is the size above which a deleted body is
	// large enough to have held a real parse loop rather than an accessor.
	removedFunctionBodySizeFloor = 128
)

// removedFunctionParserFamily is the deleted-leaf SHAPE, not a target list: on
// the measured CoreMedia pair (and every other "removed the vulnerable code"
// row inspected) the deleted symbol is a parse/decode-family leaf, because that
// is the code Apple deletes rather than guards.
var removedFunctionParserFamily = []string{"parse", "decode", "deserialize", "unmarshal", "demux", "unpack", "inflate"}

// removedFunctionColdOutline matches the compiler's cold-path outlines
// (_foo.cold, _foo.cold.3). These are codegen artifacts of the surviving
// function, not deleted leaves.
var removedFunctionColdOutline = regexp.MustCompile(`\.cold(\.[0-9]+)?$`)

// removedFunctionStaticSuffixes are per-symbol statics that appear and vanish
// with ordinary recompilation.
var removedFunctionStaticSuffixes = []string{".once", ".oncetoken", ".typeid"}

// removedFunctionLTOSuffix matches the compiler/LTO local-symbol disambiguation
// ordinal that is appended to local-linkage symbols (e.g. _ZL...E.17561). The
// ordinal is not stable across a beta->GM rebaseline, so a renumbered-but-present
// function reads as removed unless the suffix is stripped for survivor lookup.
var removedFunctionLTOSuffix = regexp.MustCompile(`\.[0-9]+$`)

// Function-start records can point into literal pools and jump tables. Reject
// only a positively decoded data body; a disassembly failure is inconclusive.
var removedFunctionInstruction = regexp.MustCompile(`(?m)^\s*0x[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+){1,4}([.[:alpha:]][[:alnum:].]*)`)

const (
	removedFunctionBodyDecodeCode   = "code"
	removedFunctionBodyDecodeFailed = "disasm-failed"
	// removedFunctionUndecodedRankCap keeps an undecoded function-start row
	// below every decoded removed leaf: it may be a jump table or literal pool.
	removedFunctionUndecodedRankCap = 0.10
	removedFunctionUndecodedTag     = "body-decode-unverified"
)

func removedFunctionDataOnlyBody(disasm string) bool {
	matches := removedFunctionInstruction.FindAllStringSubmatch(disasm, -1)
	if len(matches) == 0 {
		return false
	}
	for _, match := range matches {
		switch strings.ToLower(match[1]) {
		case "udf", ".long", ".word", ".byte":
		default:
			return false
		}
	}
	return true
}

func filterRemovedFunctionDataStarts(oldFns, newFns []IPSWFunctionFingerprint, disassemble func(IPSWFunctionFingerprint) (string, error)) []IPSWFunctionFingerprint {
	if disassemble == nil {
		return oldFns
	}
	newByKey := fingerprintMap(newFns)
	newImages := fingerprintImageSet(newFns)
	out := make([]IPSWFunctionFingerprint, 0, len(oldFns))
	for _, fn := range oldFns {
		if fn.FingerprintSource == "function-start-size" && newImages[normalizeImageKey(fn.Image)] {
			if _, survives := newByKey[functionKey(fn)]; !survives {
				body, err := disassemble(fn)
				switch {
				case err != nil:
					// Inconclusive: keep the row (a real deleted leaf must not be
					// hidden by a disassembler outage) but type it so ranking and
					// the hunter know the body was never decoded. The libarchive
					// 25G76->26A428 _xml_end jump tables survived exactly this way.
					fn.BodyDecode = removedFunctionBodyDecodeFailed
				case removedFunctionDataOnlyBody(body):
					continue
				default:
					fn.BodyDecode = removedFunctionBodyDecodeCode
				}
			}
		}
		out = append(out, fn)
	}
	return out
}

// removedFunctionSymbolIsNoise reproduces the measured 328 -> 44 census
// reduction on the CoreMedia pair. Everything it drops is a codegen or metadata
// artifact that cannot be a deleted vulnerable leaf.
func removedFunctionSymbolIsNoise(symbol string) bool {
	trimmed := strings.TrimSpace(symbol)
	if trimmed == "" {
		return true
	}
	if removedFunctionColdOutline.MatchString(trimmed) {
		return true
	}
	// ObjC metadata is emitted in uppercase (_OBJC_CLASS_$_, _OBJC_IVAR_$_,
	// __OBJC_LABEL_PROTOCOL_$_). The case-sensitive check keeps real lowercase
	// runtime entry points such as _objc_release eligible.
	bare := strings.TrimLeft(trimmed, "_")
	if strings.HasPrefix(bare, "OBJC_") {
		return true
	}
	if strings.HasPrefix(bare, "MergedGlobals") {
		return true
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "block_invoke") {
		return true
	}
	for _, suffix := range removedFunctionStaticSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func removedFunctionSymbolIsParserShape(symbol string) bool {
	lower := strings.ToLower(strings.TrimSpace(symbol))
	for _, family := range removedFunctionParserFamily {
		if strings.Contains(lower, family) {
			return true
		}
	}
	return false
}

// removedFunctionSymbolIsUnnamed reports compiler-synthesized names such as
// func_<addr> and sub_<addr>. These carry their old cache vaddr in the symbol,
// so when the image relocates in the NEW cache the symbol has no stable
// identity and reads as removed. The address-relocation gate below suppresses
// the resulting phantom.
func removedFunctionSymbolIsUnnamed(symbol string) bool {
	s := strings.ToLower(strings.TrimSpace(symbol))
	bare := strings.TrimLeft(s, "_")
	return strings.HasPrefix(bare, "func_") || strings.HasPrefix(bare, "sub_")
}

type removedFunctionCandidate struct {
	Function   IPSWFunctionFingerprint
	Companions []string
	Survivors  []string
	Rank       float64
	Tags       []string
}

// removedFunctionSymbolBase is the companion-attribution key: the symbol with
// leading underscores stripped and lowercased.
func removedFunctionSymbolBase(symbol string) string {
	return strings.ToLower(strings.TrimLeft(strings.TrimSpace(canonicalSymbol(symbol)), "_"))
}

// A parameter-list change re-mangles a C++ method without removing it. Use
// only the length-prefixed nested name; the type encoding begins after its E.
// Fail closed on symbols whose identity cannot be parsed.
func removedFunctionIdentity(symbol string) string {
	if i := strings.IndexByte(symbol, '('); i > 0 && strings.Contains(symbol[:i], "::") {
		return strings.TrimSpace(symbol[:i])
	}
	s := strings.TrimLeft(strings.TrimSpace(symbol), "_")
	if !strings.HasPrefix(s, "ZN") {
		return ""
	}
	s = s[2:]
	var parts []string
	for len(s) > 0 && s[0] >= '0' && s[0] <= '9' {
		n := 0
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
			i++
		}
		if n == 0 || i+n > len(s) {
			return ""
		}
		parts = append(parts, s[i:i+n])
		s = s[i+n:]
	}
	if len(parts) < 2 {
		return ""
	}
	if len(s) > 0 && s[0] == 'E' {
		return strings.Join(parts, "::")
	}
	if parts[len(parts)-1] == "handleMessage" || parts[len(parts)-1] == "handleMessageAsync" {
		if msg := ipcHandleMessageType(symbol); msg != "" {
			return strings.Join(parts, "::") + ":" + msg
		}
	}
	return ""
}

// dropIPCHandleMessageCodegenPhantoms removes IPC::handleMessage<T> dispatch-wrapper
// symbols from a per-image removed set. A wrapper is kept only when the same removed set
// also contains a non-wrapper symbol referencing the same message type (its
// ArgumentCoder<T>::decode leaf or receiver method), i.e. a genuine full-message removal
// whose meaningful rows already stand on their own.
func dropIPCHandleMessageCodegenPhantoms(removed []IPSWFunctionFingerprint) []IPSWFunctionFingerprint {
	// Lowercased non-wrapper symbols in the same removed set, for co-vanish lookup.
	nonWrapper := make([]string, 0, len(removed))
	for _, fn := range removed {
		if IsLocalIPCHandleMessageCodegenFunction(fn.Symbol) {
			continue
		}
		nonWrapper = append(nonWrapper, strings.ToLower(fn.Symbol))
	}
	out := make([]IPSWFunctionFingerprint, 0, len(removed))
	for _, fn := range removed {
		if !IsLocalIPCHandleMessageCodegenFunction(fn.Symbol) {
			out = append(out, fn)
			continue
		}
		msgType := ipcHandleMessageType(fn.Symbol)
		keep := false
		if msgType != "" {
			for _, other := range nonWrapper {
				if strings.Contains(other, msgType) {
					keep = true
					break
				}
			}
		}
		if keep {
			out = append(out, fn)
		}
	}
	return out
}

const ipcTupleDecoderPrefix = "__ZN3IPC7Decoder6decodeINSt3__15tupleIJ"

// ipcTupleDecoderParams returns the mangled element sequence of an
// IPC::Decoder::decode<std::tuple<T...>> instantiation, or "" for any other symbol.
func ipcTupleDecoderParams(symbol string) string {
	if !strings.HasPrefix(symbol, ipcTupleDecoderPrefix) {
		return ""
	}
	rest := symbol[len(ipcTupleDecoderPrefix):]
	if i := strings.Index(rest, "EEE"); i > 0 {
		rest = rest[:i]
	}
	if len(rest) < 12 {
		return ""
	}
	return rest
}

// dropIPCTupleDecoderInliningPhantoms removes removed IPC::Decoder::decode<std::tuple<...>>
// instantiations whose element types still appear in a surviving symbol of the same image:
// whether a tuple decoder stays out-of-line is an inliner decision, and the receiver that
// consumes the same types surviving means the message was not removed.
func dropIPCTupleDecoderInliningPhantoms(removed, survivors []IPSWFunctionFingerprint) []IPSWFunctionFingerprint {
	out := make([]IPSWFunctionFingerprint, 0, len(removed))
	for _, fn := range removed {
		params := ipcTupleDecoderParams(fn.Symbol)
		if params == "" {
			out = append(out, fn)
			continue
		}
		survived := false
		for _, s := range survivors {
			if s.Symbol != fn.Symbol && strings.Contains(s.Symbol, params) {
				survived = true
				break
			}
		}
		if !survived {
			out = append(out, fn)
		}
	}
	return out
}

// stripLTOSuffix drops a trailing compiler/LTO disambiguation ordinal so a
// renumbered local symbol can be matched across builds.
func stripLTOSuffix(symbol string) string {
	return removedFunctionLTOSuffix.ReplaceAllString(symbol, "")
}

// isSeedBuild reports whether an Apple build string denotes a pre-GA seed.
// Apple seed builds carry a trailing lowercase letter (e.g. 26A5425a); the
// matching GA build for the same marketing version drops that letter.
func isSeedBuild(build string) bool {
	trimmed := strings.TrimSpace(build)
	return trimmed != "" && trimmed[len(trimmed)-1] >= 'a' && trimmed[len(trimmed)-1] <= 'z'
}

// isSameVersionSeedToGABuildPair reports whether the input pair is a within-version
// pre-GA seed -> GA transition. On such pairs every removed local function is
// pre-release development churn, not a shipped vulnerability, so the removed-code
// lane must not mint security leads.
func isSameVersionSeedToGABuildPair(input IPSWCrossVersionDiffInput) bool {
	oldVersion := strings.TrimSpace(input.OldVersion)
	newVersion := strings.TrimSpace(input.NewVersion)
	if oldVersion == "" || newVersion == "" || oldVersion != newVersion {
		return false
	}
	return isSeedBuild(input.OldBuild) && !isSeedBuild(input.NewBuild)
}

// buildRemovedFunctionLeads enumerates the OLD side and collects symbols with no
// NEW-side counterpart on the SAME still-present image.
func buildRemovedFunctionLeads(oldFns, newFns []IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) []LeadRef {
	// Within-version pre-GA seed -> GA pairs contain development churn, not
	// shipped vulnerabilities; the removed-code lane would otherwise mint a
	// security lead for every recompiled local symbol.
	if isSameVersionSeedToGABuildPair(input) {
		return nil
	}

	newByKey := fingerprintMap(newFns)
	newImages := fingerprintImageSet(newFns)
	newByImage := fingerprintsByImage(newFns)
	newByIdentity := make(map[string]bool)
	newByStrippedBase := make(map[string]bool)
	for _, fn := range newFns {
		imageKey := normalizeImageKey(fn.Image)
		if id := removedFunctionIdentity(fn.Symbol); id != "" {
			newByIdentity[imageKey+":"+id] = true
		}
		// LTO-renumbered local symbols share a base name with a trailing ordinal.
		// Keep a stripped-base survivor map so _ZL...E.17561 old matches _ZL...E.17575 new.
		// Use the same underscore-stripped lowercased base the rest of the lane uses
		// so one-underscore and two-underscore local symbols normalize consistently.
		newByStrippedBase[imageKey+":"+removedFunctionSymbolBase(stripLTOSuffix(fn.Symbol))] = true
	}

	// Sparse address-to-image map for unnamed-function relocation detection.
	// If an old func_<addr>/sub_<addr> vaddr resolves to a different image on
	// the NEW side, the image relocated and the synthesized name is meaningless.
	newByAddress := make(map[string]map[string]bool)
	for _, fn := range newFns {
		addr := normalizeIPSWDisassemblyAddress(fn.Address)
		if addr == "" {
			continue
		}
		imageKey := normalizeImageKey(fn.Image)
		if imageKey == "" {
			continue
		}
		if newByAddress[addr] == nil {
			newByAddress[addr] = make(map[string]bool)
		}
		newByAddress[addr][imageKey] = true
	}

	intraImageShift := newUnnamedIntraImageShiftIndex(oldFns, newFns, newByKey)

	removedByImage := make(map[string][]IPSWFunctionFingerprint)
	for _, oldFn := range oldFns {
		if !validSymbol(oldFn.Symbol) {
			continue
		}
		if _, survives := newByKey[functionKey(oldFn)]; survives {
			continue
		}
		image := strings.TrimSpace(oldFn.Image)
		imageKey := normalizeImageKey(image)
		if imageKey == "" {
			continue
		}
		// Same-image assertion, the mirror of the changed-function lane's: the
		// image must still exist on the NEW side. A whole image that disappeared
		// is a different fact (removed surface) and would flood this lane with
		// every symbol the dropped dylib carried.
		if !newImages[imageKey] {
			continue
		}
		if id := removedFunctionIdentity(oldFn.Symbol); id != "" && newByIdentity[imageKey+":"+id] {
			continue
		}
		// Strip LTO/local disambiguation ordinals before declaring a local symbol
		// removed; the ordinal changes across beta->GM rebuilds even when the body
		// survives intact.
		if newByStrippedBase[imageKey+":"+removedFunctionSymbolBase(stripLTOSuffix(oldFn.Symbol))] {
			continue
		}
		// Unnamed func_/sub_ symbols embed the old cache vaddr. If that vaddr now
		// belongs to a different image in the NEW cache, the image relocated and
		// every unnamed function in it becomes a phantom removal.
		if removedFunctionSymbolIsUnnamed(oldFn.Symbol) {
			if addr := normalizeIPSWDisassemblyAddress(oldFn.Address); addr != "" {
				if newImagesAtAddr, ok := newByAddress[addr]; ok {
					relocated := false
					for img := range newImagesAtAddr {
						if img != imageKey {
							relocated = true
							break
						}
					}
					if relocated {
						continue
					}
				}
			}
			// The image can also shift WITHIN its own range (CoreImage 26A5425a ->
			// 26A428, +0x48108): the old vaddr still lands in the same image, so the
			// cross-image check above never fires and every unnamed body reads as
			// removed. Measured: 575 sub_ phantoms on that pair.
			if intraImageShift.relocated(imageKey, oldFn) {
				continue
			}
		}
		if removedFunctionSymbolIsNoise(oldFn.Symbol) {
			continue
		}
		// Local async-reply template codegen churns across every WebKit build and
		// is dropped by the changed-function lane for the same reason.
		if IsLocalAsyncReplyCodegenFunction(oldFn.Symbol) {
			continue
		}
		removedByImage[imageKey] = append(removedByImage[imageKey], oldFn)
	}
	// IPC::handleMessage<T> dispatch wrappers are pure generated glue; a wrapper
	// vanishing is not itself a security fix. Drop them UNLESS the same image also
	// removed that message's ArgumentCoder<T>::decode leaf or receiver method (a
	// genuine full-message removal), in which case the meaningful row is preserved.
	for imageKey, removed := range removedByImage {
		removedByImage[imageKey] = dropIPCHandleMessageCodegenPhantoms(removed)
		removedByImage[imageKey] = dropIPCTupleDecoderInliningPhantoms(removedByImage[imageKey], newByImage[imageKey])
		if len(removedByImage[imageKey]) == 0 {
			delete(removedByImage, imageKey)
		}
	}
	if len(removedByImage) == 0 {
		return nil
	}

	leads := make([]LeadRef, 0, 16)
	for imageKey, removed := range removedByImage {
		bases := make(map[string]IPSWFunctionFingerprint, len(removed))
		for _, fn := range removed {
			bases[removedFunctionSymbolBase(fn.Symbol)] = fn
		}
		// Companion attribution: parseWarpAtom.atomDispatch is a sub-symbol of the
		// deleted leaf _parseWarpAtom, so it is evidence ON that leaf rather than
		// its own lead. The dot boundary keeps a genuinely distinct sibling leaf
		// (_parseAtomHeader vs _parseAtom) eligible in its own right.
		companions := make(map[string][]string)
		suppressed := make(map[string]bool)
		for _, fn := range removed {
			base := removedFunctionSymbolBase(fn.Symbol)
			for otherBase := range bases {
				if otherBase == base || !strings.HasPrefix(base, otherBase+".") {
					continue
				}
				companions[otherBase] = append(companions[otherBase], canonicalSymbol(fn.Symbol))
				suppressed[base] = true
			}
		}
		for _, fn := range removed {
			base := removedFunctionSymbolBase(fn.Symbol)
			if suppressed[base] {
				continue
			}
			companionList := dedupeStrings(companions[base])
			sort.Strings(companionList)
			rank, tags := rankRemovedIPSWFunction(fn, companionList, input.SecurityKeywords)
			if fn.BodyDecode == removedFunctionBodyDecodeFailed {
				if rank > removedFunctionUndecodedRankCap {
					rank = removedFunctionUndecodedRankCap
				}
				tags = append(tags, removedFunctionUndecodedTag)
			}
			leads = append(leads, removedFunctionLead(removedFunctionCandidate{
				Function:   fn,
				Companions: companionList,
				Survivors:  survivingSiblingSymbols(fn, newByImage[imageKey], input.SecurityKeywords, 4),
				Rank:       rank,
				Tags:       tags,
			}, input))
		}
	}
	sortLeadRefs(leads)
	return leads
}

// survivingSiblingSymbols names NEW-side symbols on the same image that share a
// keyword family with the deleted leaf. Those are the variant-hunt targets: the
// deleted code is unreachable, the surviving family member may still carry the
// pattern.
func survivingSiblingSymbols(removed IPSWFunctionFingerprint, survivors []IPSWFunctionFingerprint, keywords []string, limit int) []string {
	if limit <= 0 || len(survivors) == 0 {
		return nil
	}
	removedHits := matchedKeywords(canonicalSymbol(removed.Symbol), keywords)
	if len(removedHits) == 0 && !removedFunctionSymbolIsParserShape(removed.Symbol) {
		return nil
	}
	out := make([]string, 0, limit)
	names := make([]string, 0, len(survivors))
	for _, fn := range survivors {
		names = append(names, canonicalSymbol(fn.Symbol))
	}
	sort.Strings(names)
	receiver := removedFunctionIdentity(removed.Symbol)
	if cut := strings.LastIndex(receiver, "::"); cut >= 0 {
		receiver = receiver[:cut]
	} else {
		receiver = ""
	}
	// Keep receiver siblings ahead of generic keyword matches. A broad image
	// such as WebKit contains unrelated parser families whose names sort first.
	sort.SliceStable(names, func(i, j int) bool {
		a, b := removedFunctionIdentity(names[i]), removedFunctionIdentity(names[j])
		return receiver != "" && strings.HasPrefix(a, receiver+"::") && !strings.HasPrefix(b, receiver+"::")
	})
	for _, name := range names {
		if removedFunctionSymbolIsNoise(name) {
			continue
		}
		shared := intersectStrings(removedHits, matchedKeywords(name, keywords))
		if len(shared) == 0 && !(removedFunctionSymbolIsParserShape(removed.Symbol) && removedFunctionSymbolIsParserShape(name)) {
			continue
		}
		out = append(out, name)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func rankRemovedIPSWFunction(fn IPSWFunctionFingerprint, companions []string, keywords []string) (float64, []string) {
	score := 0.40
	tags := []string{"ipsw", "cross-version", removedFunctionTag}
	if keywordHits(fn.Image, keywords) > 0 {
		score += 0.20
		tags = append(tags, "security-relevant-image")
	}
	if hits := matchedKeywords(fn.Image+" "+fn.Symbol, keywords); len(hits) > 0 {
		score += minFloat(0.25, float64(len(hits))*0.06)
		tags = append(tags, hits...)
	}
	if removedFunctionSymbolIsParserShape(fn.Symbol) {
		score += 0.15
		tags = append(tags, "removed-parser-leaf")
	}
	if len(companions) > 0 {
		// A deleted leaf plus its deleted dispatch table is the binary signature
		// of "removed the vulnerable code" (the measured CoreMedia shape).
		score += 0.10
		tags = append(tags, "removed-dispatch-table")
	}
	if fn.Size >= removedFunctionBodySizeFloor {
		score += minFloat(0.10, float64(fn.Size)/8192.0)
	}
	return clampFloat(score, 0, 1), dedupeStrings(tags)
}

func removedFunctionLead(candidate removedFunctionCandidate, input IPSWCrossVersionDiffInput) LeadRef {
	oldLabel := versionLabel(input.OldVersion, input.OldBuild, "N-1")
	newLabel := versionLabel(input.NewVersion, input.NewBuild, "N")
	platform := platformDisplayName(input)
	symbol := canonicalSymbol(candidate.Function.Symbol)
	id := stableLeadID(platform, "removed", candidate.Function.Image, symbol, oldLabel, newLabel)
	companions := strings.Join(candidate.Companions, ", ")
	survivors := strings.Join(candidate.Survivors, ", ")

	hypothesis := fmt.Sprintf("%s exists in %s on %s %s and is ABSENT on %s while the image itself survives: the candidate fix shape is \"a memory corruption issue was addressed by removing the vulnerable code\". The deleted body is only readable on the N-1 side, so disassemble %s at %s in the OLD cache, recover the primitive it carried, then test whether a surviving sibling or caller on the N side still carries the same pattern.", symbol, candidate.Function.Image, platform, oldLabel, newLabel, symbol, candidate.Function.Address)
	if companions != "" {
		hypothesis += fmt.Sprintf(" Companion symbols deleted alongside it: %s.", companions)
	}
	if survivors != "" {
		hypothesis += fmt.Sprintf(" Surviving same-family N-side symbols to audit for the same pattern: %s.", survivors)
	}
	if candidate.Function.BodyDecode == removedFunctionBodyDecodeFailed {
		hypothesis += fmt.Sprintf(" FIRST STEP: the producer could not disassemble %s, so it may be a jump table or literal pool rather than code; disassemble it in the OLD cache and discard the row (classify semantic-false-positive) if every word decodes as udf/.long data.", symbol)
	}
	hypothesis += " REQUIRED APPLEWORM miss-retrospective action: classify why our prior variant-diff / static-audit / fuzz coverage missed this removal, then run the exact command in miss_retrospective_command. Allowed classes: missing-guard-pattern, missing-surface, missing-symbol, benign-codegen-false-negative, semantic-false-positive, new-attack-class, coverage-gap."

	lead := LeadRef{
		ID:              id,
		Source:          "ipsw-cross-version-diff",
		LeadType:        removedFunctionLeadType,
		TargetBinary:    candidate.Function.Image,
		TargetFunction:  symbol,
		ChangedFunction: symbol,
		OldVersion:      oldLabel,
		NewVersion:      newLabel,
		Hypothesis:      hypothesis,
		Evidence:        fmt.Sprintf("old-minus-new (__TEXT,__text) symbol census: %s size=%d addr=%s sha256=%s present on %s, absent on %s, image present on both sides; companions=[%s]; surviving_same_family=[%s]", symbol, candidate.Function.Size, candidate.Function.Address, shortHash(candidate.Function.BytesSHA256), oldLabel, newLabel, companions, survivors),
		Confidence:      clampFloat(0.40+candidate.Rank*0.40, 0, 0.90),
		Rank:            candidate.Rank,
		Tags:            dedupeStrings(append([]string{"miss-retrospective"}, candidate.Tags...)),
		Metadata: map[string]string{
			"removed_symbol":            symbol,
			"removed_side":              "old",
			"removed_companion_symbols": companions,
			"surviving_same_family":     survivors,
			"old_address":               candidate.Function.Address,
			"old_size":                  strconv.Itoa(candidate.Function.Size),
			"old_hash":                  candidate.Function.BytesSHA256,
			"old_fingerprint_source":    candidate.Function.FingerprintSource,
			"old_body_decode":           removedFunctionBodyDecodeLabel(candidate.Function),
			"platform":                  strings.ToLower(platform),
			// The deleted body has no N-side counterpart, so the old/new guard
			// comparison is inapplicable by construction rather than unavailable.
			// Downstream must not rank-cap this lane as a degraded byte-hash row.
			"disasm_cache_label":      "old",
			"guard_refinement":        "not-applicable",
			"guard_refinement_reason": "removed-code-has-no-new-side-body",
		},
	}
	ensureMetadata(&lead)
	lead.Metadata["miss_retrospective_class"] = "TBD"
	lead.Metadata["miss_retrospective_contract"] = "classify the miss and run the miss_retrospective_command before hunting"
	lead.Metadata["miss_retrospective_command"] = fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class <CLASS> -details '<why missed>' [-image %s] [-symbol %s] [-keyword <keyword>] [-pattern <pattern>]", id, candidate.Function.Image, symbol)
	return lead
}

// removedFunctionBodyDecodeLabel names the data-start check result for lead
// metadata. "not-checked" covers symbol-sized rows the check never applies to.
func removedFunctionBodyDecodeLabel(fn IPSWFunctionFingerprint) string {
	if fn.BodyDecode == "" {
		return "not-checked"
	}
	return fn.BodyDecode
}

// removedFunctionLaneReserve bounds the removed-code lane's share of the lead
// budget. The lane must be reachable (a noisy changed-function pair must not be
// able to consume every slot, which is how this class stayed invisible) but it
// must never outrank the changed-function lane on volume.
func removedFunctionLaneReserve(maxLeads, available int) int {
	if maxLeads <= 0 || available <= 0 {
		return 0
	}
	reserve := maxLeads / 8
	if reserve < 1 {
		reserve = 1
	}
	if reserve > available {
		reserve = available
	}
	if reserve > maxLeads/2 {
		reserve = maxLeads / 2
	}
	return reserve
}

// leadTypeSkipsGuardRefinement reports whether a lead type describes a fact that
// the old/new guard-disassembly comparison cannot refine. Inventory rows
// (new/modified surface binary) describe a FILE, and a removed-code row has no
// NEW-side body by construction, so pairing disassembly is impossible. These
// leads must pass THROUGH refinement; dropping them for want of a change context
// is what makes a deleted-leaf fix read as a clean pair.
func leadTypeSkipsGuardRefinement(leadType string) bool {
	switch leadType {
	case "new_surface_binary", "modified_surface_binary", removedFunctionLeadType, "signature_changed_function":
		return true
	}
	return false
}

// unnamedIntraImageShiftIndex detects unnamed functions that moved inside a
// surviving image. Named functions that survive by key are anchors: their
// old->new address delta is the local slide for the code around them (piecewise
// constant, because insertions only shift what follows them). An unnamed old
// body at A is relocated, not removed, when the NEW image starts a function of
// the identical size at exactly A + slide of the nearest preceding or following
// anchor. Exact address plus exact size keeps a truly deleted body emitting:
// its predicted slot holds a different function or none at all.
type unnamedIntraImageShiftIndex struct {
	anchors map[string][]removedFunctionShiftAnchor // imageKey -> sorted by old
	newSize map[string]int                          // imageKey + ":" + new addr -> size
}

type removedFunctionShiftAnchor struct {
	old, new uint64
}

func parseRemovedFunctionAddress(address string) (uint64, bool) {
	normalized := normalizeIPSWDisassemblyAddress(address)
	if !strings.HasPrefix(normalized, "0x") {
		return 0, false
	}
	value, err := strconv.ParseUint(strings.TrimPrefix(normalized, "0x"), 16, 64)
	return value, err == nil && value != 0
}

func newUnnamedIntraImageShiftIndex(oldFns, newFns []IPSWFunctionFingerprint, newByKey map[string]IPSWFunctionFingerprint) unnamedIntraImageShiftIndex {
	index := unnamedIntraImageShiftIndex{
		anchors: make(map[string][]removedFunctionShiftAnchor),
		newSize: make(map[string]int, len(newFns)),
	}
	for _, fn := range newFns {
		imageKey := normalizeImageKey(fn.Image)
		if addr, ok := parseRemovedFunctionAddress(fn.Address); ok && imageKey != "" && fn.Size > 0 {
			index.newSize[imageKey+":"+strconv.FormatUint(addr, 16)] = fn.Size
		}
	}
	for _, oldFn := range oldFns {
		if !validSymbol(oldFn.Symbol) || removedFunctionSymbolIsUnnamed(oldFn.Symbol) {
			continue
		}
		newFn, ok := newByKey[functionKey(oldFn)]
		if !ok {
			continue
		}
		imageKey := normalizeImageKey(oldFn.Image)
		if imageKey == "" || imageKey != normalizeImageKey(newFn.Image) {
			continue
		}
		oldAddr, okOld := parseRemovedFunctionAddress(oldFn.Address)
		newAddr, okNew := parseRemovedFunctionAddress(newFn.Address)
		if !okOld || !okNew {
			continue
		}
		index.anchors[imageKey] = append(index.anchors[imageKey], removedFunctionShiftAnchor{old: oldAddr, new: newAddr})
	}
	for imageKey := range index.anchors {
		anchors := index.anchors[imageKey]
		sort.Slice(anchors, func(i, j int) bool { return anchors[i].old < anchors[j].old })
	}
	return index
}

func (index unnamedIntraImageShiftIndex) relocated(imageKey string, oldFn IPSWFunctionFingerprint) bool {
	if oldFn.Size <= 0 {
		return false
	}
	addr, ok := parseRemovedFunctionAddress(oldFn.Address)
	if !ok {
		return false
	}
	anchors := index.anchors[imageKey]
	if len(anchors) == 0 {
		return false
	}
	next := sort.Search(len(anchors), func(i int) bool { return anchors[i].old > addr })
	for _, i := range []int{next - 1, next} {
		if i < 0 || i >= len(anchors) {
			continue
		}
		predicted := addr + (anchors[i].new - anchors[i].old) // two's-complement wrap handles negative slides
		if size, ok := index.newSize[imageKey+":"+strconv.FormatUint(predicted, 16)]; ok && size == oldFn.Size {
			return true
		}
	}
	return false
}

// parseVersionLabel inverts versionLabel ("<version> (<build>)"), the exact
// label format this package writes into LeadRef.OldVersion/NewVersion.
func parseVersionLabel(label string) (version, build string, ok bool) {
	label = strings.TrimSpace(label)
	open := strings.LastIndex(label, " (")
	if open <= 0 || !strings.HasSuffix(label, ")") {
		return "", "", false
	}
	version = strings.TrimSpace(label[:open])
	build = strings.TrimSpace(label[open+2 : len(label)-1])
	return version, build, version != "" && build != ""
}

// RemovedFunctionLeadIsSeedToGAChurn re-applies the producer's
// isSameVersionSeedToGABuildPair gate to an already-persisted lead. Lead files
// written before that gate existed (and later rewritten in place by
// variant-miss-fix) kept serving seed->GA development churn as removed-code
// seeds; queue readers call this so a producer gate cannot be bypassed by a
// stale batch.
func RemovedFunctionLeadIsSeedToGAChurn(lead LeadRef) bool {
	if !strings.EqualFold(strings.TrimSpace(lead.LeadType), removedFunctionLeadType) {
		return false
	}
	oldVersion, oldBuild, okOld := parseVersionLabel(lead.OldVersion)
	newVersion, newBuild, okNew := parseVersionLabel(lead.NewVersion)
	if !okOld || !okNew {
		return false
	}
	return isSameVersionSeedToGABuildPair(IPSWCrossVersionDiffInput{
		OldVersion: oldVersion, OldBuild: oldBuild, NewVersion: newVersion, NewBuild: newBuild,
	})
}

// Masked-body survivor lookup bounds. Each old candidate disassembles at most
// maskedSurvivorCandidatesPerOld new bodies; the pass stops after
// maskedSurvivorMaxOld old bodies so a heavily stripped image cannot turn the
// census into a whole-cache disassembly.
const (
	maskedSurvivorMaxOld           = 512
	maskedSurvivorCandidatesPerOld = 3
	maskedSurvivorMaxSlide         = 1 << 24
)

// filterRemovedFunctionMaskedBodySurvivors drops unnamed sub_/func_ functions
// whose body survives at a different address in the same image. Stripped
// regions slide between builds (PDFKit 26A428 -> 26A434, +0x1000) while the
// nearest named anchors sit across an insertion point, so the anchor-slide
// index predicts the wrong slot and BytesSHA256 (raw bytes, PC-relative
// immediates included) cannot match. Here the comparison key is the
// disassembly normalized by normalizeDisassemblyForFingerprint, which masks
// adr/adrp/b/bl/b.cond/cb*/tb* operands. Candidates are new-only unnamed
// functions of equal size in the same image, tried at the image's last matched
// slide first and then nearest-first. A disassembly failure is inconclusive
// and keeps the row.
func filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns []IPSWFunctionFingerprint, disassembleOld, disassembleNew func(IPSWFunctionFingerprint) (string, error)) []IPSWFunctionFingerprint {
	if disassembleOld == nil || disassembleNew == nil {
		return oldFns
	}
	oldByKey := fingerprintMap(oldFns)
	newByKey := fingerprintMap(newFns)
	newImages := fingerprintImageSet(newFns)
	shift := newUnnamedIntraImageShiftIndex(oldFns, newFns, newByKey)

	type sized struct {
		image string
		size  int
	}
	pool := make(map[sized][]IPSWFunctionFingerprint)
	for _, fn := range newFns {
		if !removedFunctionSymbolIsUnnamed(fn.Symbol) || fn.Size <= 0 {
			continue
		}
		if _, existed := oldByKey[functionKey(fn)]; existed {
			continue
		}
		if _, ok := parseRemovedFunctionAddress(fn.Address); !ok {
			continue
		}
		k := sized{normalizeImageKey(fn.Image), fn.Size}
		pool[k] = append(pool[k], fn)
	}

	newHash := make(map[string]string)
	hashNew := func(fn IPSWFunctionFingerprint) string {
		key := functionKey(fn)
		if h, ok := newHash[key]; ok {
			return h
		}
		h := ""
		if body, err := disassembleNew(fn); err == nil && strings.TrimSpace(body) != "" {
			h = sha256String(normalizeDisassemblyForFingerprint(body))
		}
		newHash[key] = h
		return h
	}

	lastSlide := make(map[string]int64)
	claimed := make(map[string]bool)
	budget := maskedSurvivorMaxOld
	out := make([]IPSWFunctionFingerprint, 0, len(oldFns))
	for _, fn := range oldFns {
		imageKey := normalizeImageKey(fn.Image)
		if budget <= 0 || !removedFunctionSymbolIsUnnamed(fn.Symbol) || fn.Size <= 0 || imageKey == "" || !newImages[imageKey] {
			out = append(out, fn)
			continue
		}
		if _, survives := newByKey[functionKey(fn)]; survives || shift.relocated(imageKey, fn) {
			out = append(out, fn)
			continue
		}
		oldAddr, ok := parseRemovedFunctionAddress(fn.Address)
		candidates := pool[sized{imageKey, fn.Size}]
		if !ok || len(candidates) == 0 {
			out = append(out, fn)
			continue
		}
		type ranked struct {
			fn   IPSWFunctionFingerprint
			dist int64
		}
		var ordered []ranked
		preferred, hasPreferred := lastSlide[imageKey]
		for _, c := range candidates {
			if claimed[functionKey(c)] {
				continue
			}
			newAddr, _ := parseRemovedFunctionAddress(c.Address)
			slide := int64(newAddr - oldAddr)
			dist := slide
			if dist < 0 {
				dist = -dist
			}
			if dist > maskedSurvivorMaxSlide {
				continue
			}
			if hasPreferred && slide == preferred {
				dist = -1
			}
			ordered = append(ordered, ranked{c, dist})
		}
		if len(ordered) == 0 {
			out = append(out, fn)
			continue
		}
		sort.Slice(ordered, func(i, j int) bool { return ordered[i].dist < ordered[j].dist })
		if len(ordered) > maskedSurvivorCandidatesPerOld {
			ordered = ordered[:maskedSurvivorCandidatesPerOld]
		}
		budget--
		body, err := disassembleOld(fn)
		if err != nil || strings.TrimSpace(body) == "" {
			out = append(out, fn)
			continue
		}
		oldHash := sha256String(normalizeDisassemblyForFingerprint(body))
		matched := false
		for _, c := range ordered {
			if hashNew(c.fn) == oldHash {
				newAddr, _ := parseRemovedFunctionAddress(c.fn.Address)
				lastSlide[imageKey] = int64(newAddr - oldAddr)
				claimed[functionKey(c.fn)] = true
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, fn)
		}
	}
	return out
}

// Renamed-callee-superset lookup bounds (see
// filterRemovedFunctionRenamedCalleeSuperset).
const (
	renamedCalleeMaxOld            = 128
	renamedCalleeCandidatesPerOld  = 16
	renamedCalleeMinOldCallees     = 2
	renamedCalleeContainmentMinNum = 4 // containment >= 4/5 of the old callee set
	renamedCalleeContainmentDen    = 5
)

// removedFunctionCalleeSet returns the distinct named direct-call targets of a
// disassembly body: `bl`/`b` operands that are symbols, plus ipsw
// "; symbol stub for: name" annotations on raw-address calls.
func removedFunctionCalleeSet(disasm string) map[string]bool {
	out := make(map[string]bool)
	for _, line := range strings.Split(disasm, "\n") {
		comment := ""
		if semi := strings.Index(line, ";"); semi >= 0 {
			comment = strings.TrimSpace(line[semi+1:])
			line = line[:semi]
		}
		line = strings.TrimSpace(line)
		if colon := strings.Index(line, ":"); colon >= 0 && strings.HasPrefix(strings.ToLower(line), "0x") {
			line = strings.TrimSpace(line[colon+1:])
		}
		fields := strings.Fields(line)
		// Skip raw opcode bytes ("5f ea ff 97") ahead of the mnemonic.
		for len(fields) > 0 && len(fields[0]) == 2 && isHexToken(fields[0]) {
			fields = fields[1:]
		}
		if len(fields) < 2 || (fields[0] != "bl" && fields[0] != "b") {
			continue
		}
		target := fields[1]
		if !strings.HasPrefix(strings.ToLower(target), "0x") && !strings.HasPrefix(target, "#") {
			out[strings.TrimLeft(target, "_")] = true
			continue
		}
		if i := strings.Index(comment, "symbol stub for:"); i >= 0 {
			if name := strings.TrimSpace(comment[i+len("symbol stub for:"):]); name != "" {
				out[strings.TrimLeft(strings.Fields(name)[0], "_")] = true
			}
		}
	}
	return out
}

func isHexToken(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return s != ""
}

// filterRemovedFunctionRenamedCalleeSuperset drops a removed NAMED function
// whose body was merged/renamed into a new-only named function in the same
// image: the new body calls at least 4/5 of the old body's named callees. The
// 27.2->27.3 libxpc __resolve_and_stat_path -> __xpc_bundle_resolve_root_at_path
// refactor produced a "vulnerable code removed" lead with
// surviving_same_family=[] because pairing was by symbol name only. A
// disassembly failure or too-small callee set is inconclusive and keeps the row.
func filterRemovedFunctionRenamedCalleeSuperset(oldFns, newFns []IPSWFunctionFingerprint, disassembleOld, disassembleNew func(IPSWFunctionFingerprint) (string, error)) []IPSWFunctionFingerprint {
	if disassembleOld == nil || disassembleNew == nil {
		return oldFns
	}
	oldByKey := fingerprintMap(oldFns)
	newByKey := fingerprintMap(newFns)
	newImages := fingerprintImageSet(newFns)
	pool := make(map[string][]IPSWFunctionFingerprint)
	for _, fn := range newFns {
		if removedFunctionSymbolIsUnnamed(fn.Symbol) || fn.Size <= 0 {
			continue
		}
		if _, existed := oldByKey[functionKey(fn)]; existed {
			continue
		}
		k := normalizeImageKey(fn.Image)
		pool[k] = append(pool[k], fn)
	}
	newCallees := make(map[string]map[string]bool)
	calleesNew := func(fn IPSWFunctionFingerprint) map[string]bool {
		key := functionKey(fn)
		if c, ok := newCallees[key]; ok {
			return c
		}
		var c map[string]bool
		if body, err := disassembleNew(fn); err == nil {
			c = removedFunctionCalleeSet(body)
		}
		newCallees[key] = c
		return c
	}
	budget := renamedCalleeMaxOld
	out := make([]IPSWFunctionFingerprint, 0, len(oldFns))
	for _, fn := range oldFns {
		imageKey := normalizeImageKey(fn.Image)
		if budget <= 0 || removedFunctionSymbolIsUnnamed(fn.Symbol) || fn.Size <= 0 || imageKey == "" || !newImages[imageKey] {
			out = append(out, fn)
			continue
		}
		if _, survives := newByKey[functionKey(fn)]; survives {
			out = append(out, fn)
			continue
		}
		var cands []IPSWFunctionFingerprint
		for _, c := range pool[imageKey] {
			if c.Size*2 >= fn.Size && c.Size <= fn.Size*8 {
				cands = append(cands, c)
			}
		}
		if len(cands) == 0 {
			out = append(out, fn)
			continue
		}
		sizeDist := func(c IPSWFunctionFingerprint) int {
			if d := c.Size - fn.Size; d >= 0 {
				return d
			} else {
				return -d
			}
		}
		sort.SliceStable(cands, func(i, j int) bool { return sizeDist(cands[i]) < sizeDist(cands[j]) })
		if len(cands) > renamedCalleeCandidatesPerOld {
			cands = cands[:renamedCalleeCandidatesPerOld]
		}
		budget--
		body, err := disassembleOld(fn)
		if err != nil {
			out = append(out, fn)
			continue
		}
		oldSet := removedFunctionCalleeSet(body)
		if len(oldSet) < renamedCalleeMinOldCallees {
			out = append(out, fn)
			continue
		}
		matched := false
		for _, c := range cands {
			ns := calleesNew(c)
			hit := 0
			for name := range oldSet {
				if ns[name] {
					hit++
				}
			}
			if hit*renamedCalleeContainmentDen >= len(oldSet)*renamedCalleeContainmentMinNum {
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, fn)
		}
	}
	return out
}

// removedFunctionObjCSelectorKey splits an ObjC method symbol
// "+[Class sel:arg:...]" / "-[Class sel...]" into the class identity (kind,
// class) and the first selector keyword. ok=false for anything else.
func removedFunctionObjCSelectorKey(symbol string) (classKey, firstKeyword string, ok bool) {
	s := strings.TrimSpace(symbol)
	if len(s) < 5 || (s[0] != '+' && s[0] != '-') || s[1] != '[' || !strings.HasSuffix(s, "]") {
		return "", "", false
	}
	body := s[2 : len(s)-1]
	sp := strings.IndexByte(body, ' ')
	if sp <= 0 || sp == len(body)-1 {
		return "", "", false
	}
	sel := body[sp+1:]
	kw := sel
	if i := strings.IndexByte(sel, ':'); i >= 0 {
		kw = sel[:i]
	}
	if kw == "" {
		return "", "", false
	}
	return s[:1] + body[:sp], kw, true
}

// filterRemovedFunctionObjCSelectorRename drops a removed ObjC method when a
// new-only method on the same class and kind shares its first selector keyword:
// a signature collapse (CoreBluetooth +[CBDevice updateRemoteSendEvent:...]
// 25G76 -> 27.0) is a rename, not a deletion. A removed selector with no
// same-keyword new-side sibling stays.
func filterRemovedFunctionObjCSelectorRename(oldFns, newFns []IPSWFunctionFingerprint) []IPSWFunctionFingerprint {
	oldByKey := fingerprintMap(oldFns)
	newOnly := make(map[string]bool)
	for _, fn := range newFns {
		if _, existed := oldByKey[functionKey(fn)]; existed {
			continue
		}
		if class, kw, ok := removedFunctionObjCSelectorKey(fn.Symbol); ok {
			newOnly[normalizeImageKey(fn.Image)+"|"+class+"|"+kw] = true
		}
	}
	if len(newOnly) == 0 {
		return oldFns
	}
	newByKey := fingerprintMap(newFns)
	out := make([]IPSWFunctionFingerprint, 0, len(oldFns))
	for _, fn := range oldFns {
		if _, survives := newByKey[functionKey(fn)]; !survives {
			if class, kw, ok := removedFunctionObjCSelectorKey(fn.Symbol); ok && newOnly[normalizeImageKey(fn.Image)+"|"+class+"|"+kw] {
				continue
			}
		}
		out = append(out, fn)
	}
	return out
}
