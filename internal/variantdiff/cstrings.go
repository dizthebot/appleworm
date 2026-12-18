package variantdiff

import (
	"context"
	"debug/macho"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// compareStandaloneCStrings is the semantic fallback for standalone Mach-O pairs
// whose LC_FUNCTION_STARTS comparison is dominated by a whole-component rebuild.
// Counts cover the full sorted-unique delta; samples are bounded for lead metadata.
func compareStandaloneCStrings(oldPath, newPath string, sampleLimit int) (added, removed []string, addedCount, removedCount int, err error) {
	oldValues, err := standaloneCStringSet(oldPath)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("old __cstring: %w", err)
	}
	newValues, err := standaloneCStringSet(newPath)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("new __cstring: %w", err)
	}
	for value := range newValues {
		if !oldValues[value] {
			added = append(added, value)
		}
	}
	for value := range oldValues {
		if !newValues[value] {
			removed = append(removed, value)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	addedCount, removedCount = len(added), len(removed)
	if sampleLimit >= 0 && len(added) > sampleLimit {
		added = added[:sampleLimit]
	}
	if sampleLimit >= 0 && len(removed) > sampleLimit {
		removed = removed[:sampleLimit]
	}
	return added, removed, addedCount, removedCount, nil
}

func standaloneCStringSet(path string) (map[string]bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var image *macho.File
	if fat, fatErr := macho.NewFatFile(file); fatErr == nil {
		defer fat.Close()
		for _, arch := range fat.Arches {
			if arch.Cpu == macho.CpuArm64 {
				image = arch.File
				break
			}
		}
		if image == nil {
			return nil, fmt.Errorf("universal binary has no arm64/arm64e slice")
		}
	} else {
		image, err = macho.NewFile(file)
		if err != nil {
			return nil, fmt.Errorf("not a Mach-O: %w", err)
		}
		defer image.Close()
		if image.Cpu != macho.CpuArm64 {
			return nil, fmt.Errorf("cpu %s is not arm64/arm64e", image.Cpu)
		}
	}

	section := image.Section("__cstring")
	if section == nil {
		return map[string]bool{}, nil
	}
	raw, err := section.Data()
	if err != nil {
		return nil, fmt.Errorf("read section: %w", err)
	}
	values := make(map[string]bool)
	for _, field := range strings.Split(string(raw), "\x00") {
		if field != "" {
			values[field] = true
		}
	}
	return values, nil
}

func quotedStringSample(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, strconv.Quote(value))
	}
	return strings.Join(parts, ", ")
}

// STRING-LITERAL DIFF CHANNEL
//
// The cross-version diff was function-fingerprint only: {Image, Symbol, Address, Size,
// BytesSHA256}. That channel missed CVE-2026-65346 (ImageIO _CGImageCreateByScaling
// 32-bit dst-stride overflow, fixed in macOS Tahoe 26.6.2) twice over:
//
//   - The 25G76->25G83 symbol delta is dominated by unrelated GIF churn
//     (GIFReadPlugin::initialize, GlobalGIFInfo::globalColorMap) belonging to the
//     SEPARATE CVE-2026-65347, so the ranked function leads point away from the bug.
//   - The added guard, by contrast, ships a diagnostic string that names the vulnerable
//     expression outright: "*** ERROR: dstRowBytes overflow: dstWidth=%zu * (bpp/8)=%u".
//
// Apple's guards routinely log the expression they protect, so an ADDED string literal is
// a higher-signal, far cheaper patch marker than a function-body delta -- one `ipsw dyld
// macho --strings` call per image per build, no disassembly. This channel runs
// INDEPENDENTLY of disassembly refinement: when the function channel filters everything
// out as noise, the string channel must still be able to name the patched leaf.

// IPSWStringFingerprint is one C string literal in one image.
type IPSWStringFingerprint struct {
	Image   string `json:"image"`
	Address string `json:"address,omitempty"`
	Value   string `json:"value"`
}

// guardStringSignal classifies an added literal. The class and score decide rank; they
// never decide admission -- every added literal in a diffed image stays a candidate,
// because a guard Apple worded unusually must not be filtered out by our vocabulary.
type guardStringSignal struct {
	Class string
	Score float64
	Why   string
}

// Diagnostic vocabulary. Ranking only: an unrecognised literal is still emitted, one rank
// tier lower. Kept deliberately small -- a large vocabulary makes everything top-ranked.
var guardStringTokens = []struct {
	token string
	class string
	score float64
}{
	{"invalid message dispatched", "ipc-messagecheck-guard", 0.42},
	{"overflow", "overflow-guard", 0.40},
	{"out of range", "bounds-guard", 0.34},
	{"out-of-range", "bounds-guard", 0.34},
	{"exceeds", "bounds-guard", 0.32},
	{"too large", "bounds-guard", 0.32},
	{"too many", "bounds-guard", 0.28},
	{"truncat", "truncation-guard", 0.28},
	{"underflow", "overflow-guard", 0.30},
	{"bounds", "bounds-guard", 0.26},
	{"invalid", "validation-guard", 0.20},
	{"must be", "validation-guard", 0.20},
	{"mismatch", "validation-guard", 0.18},
	{"unsupported", "validation-guard", 0.14},
	{"negative", "validation-guard", 0.18},
	{"corrupt", "validation-guard", 0.20},
}

var (
	// "0x18d9111a9: \"*** ERROR: dstRowBytes overflow: dstWidth=%zu * (bpp/8)=%u\\n\""
	ipswStringLineRe = regexp.MustCompile(`^\s*(0x[0-9a-fA-F]+)\s*:\s*"(.*)"\s*$`)
	printfConvRe     = regexp.MustCompile(`%[-+ #0]*[0-9*]*(?:\.[0-9*]+)?(?:hh|h|ll|l|L|z|j|t)?[diouxXeEfgGaAcspn]`)
	// An expression the guard is protecting: an identifier next to an arithmetic
	// operator, e.g. "dstWidth=%zu * (bpp/8)=%u" or "lumaPlaneSize overflow [%ld * %ld]".
	arithmeticExprRe = regexp.MustCompile(`[*+]|<<|\bshift\b`)
	// A guard token on its own is a SUBSTRING match, and CLAUDE.md forbids gating on one.
	// Apple's guards ship as DIAGNOSTICS: they either interpolate the rejected value or
	// carry an explicit diagnostic marker. Requiring that co-occurrence is what stops the
	// CSS declaration "overflow: hidden" in WebKit's PDF annotation UA stylesheet from
	// being served as an `overflow-guard` lead at rank 0.40 (measured FP, iOS 23E254 vs
	// 23F77). A token hit with neither shape is still EMITTED, one tier down -- admission
	// stays permissive, only the guard CLASS is withheld.
	guardDiagnosticMarkerRe = regexp.MustCompile(`(?i)\*\*\*|\berror\b|\bwarning\b|assert|\babort\b`)
	// Unanchored: stub macros embed the XBS path after a prefix ("Unimplemented at <root>/...").
	// Two shapes: the project Sources tree, and Internal-SDK headers (WebKitAdditions).
	appleBuildRootSourceRe = regexp.MustCompile(`/AppleInternal/Library/BuildRoots/[^/]+/(?:Library/Caches/com\.apple\.xbs/TemporaryDirectory\.[^/]+/Sources/[^/]+/|Applications/Xcode\.app/Contents/Developer/Platforms/[^/]+/Developer/SDKs/[^/]+/usr/(?:local/)?include/)`)
	sourceLineMarkerRe     = regexp.MustCompile(` ([0-9]+): `)
	sourceFileLineRe       = regexp.MustCompile(`(\.(?:m|mm|c|cc|cpp|swift|h)):[0-9]+\b`)
	// Integer/size printf conversions. Apple retypes a diagnostic's interpolation
	// ("[%ld * %ld]" -> "[%u * %u]") without touching the guard it reports; the guard
	// existed on both builds, so the literal is not an addition. Measured FP: ImageIO
	// 25G76 -> 26A428 "lumaPlaneSize overflow" emitted as added_guard_string while the
	// umull/tst/b.ne in ATXReadPlugin::decodeImageData420f was byte-equivalent.
	printfIntConversionRe = regexp.MustCompile(`%[-+ #0]*[0-9]*(?:\.[0-9]+)?(?:hh|h|ll|l|j|z|t|q)?[diouxX]`)
	// A resource blob (stylesheet, markup, template) is data the image SHIPS, not a
	// diagnostic it EMITS, so it can never be a guard at any rank.
	cssRuleBlockRe = regexp.MustCompile(`(?m)[#.@][A-Za-z_][\w-]*\s*\{[^}]*:`)
	// An opaque identifier (UUID, hex digest) is a value the image embeds, not a
	// message it emits. It carries no expression, so it can never name a guard.
	// Measured FP: libsandbox.1.dylib "6B1D2775-3EE0-4D81-91D7-9EF5E8EB6EE3"
	// (26A5425a vs 26A428) was ranked the top actionable hunt row.
	uuidLiteralRe      = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)
	hexDigestLiteralRe = regexp.MustCompile(`^(?:0[xX])?[0-9A-Fa-f]{16,}$`)
)

// Guard-string classes the producer assigns to literals that do NOT look like a
// runtime diagnostic. Leads in these classes stay visible as feature-audit seeds,
// but downstream rankers must not hand them a payout ceiling.
const (
	GuardStringClassResource   = "resource-literal"
	GuardStringClassIdentifier = "identifier-literal"
	GuardStringClassAdded      = "added-literal"
)

// GuardStringClassIsDiagnostic reports whether a producer-assigned guard_string_class
// means the literal was admitted as a diagnostic (it interpolates a value or carries a
// diagnostic marker). Unknown/empty classes are treated as diagnostic so older leads
// without the field are not silently demoted.
func GuardStringClassIsDiagnostic(class string) bool {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case GuardStringClassResource, GuardStringClassIdentifier, GuardStringClassAdded:
		return false
	default:
		return true
	}
}

// isIdentifierLiteral reports whether a literal is an opaque identifier value.
func isIdentifierLiteral(value string) bool {
	trimmed := strings.TrimSpace(value)
	return uuidLiteralRe.MatchString(trimmed) || hexDigestLiteralRe.MatchString(trimmed)
}

// normalizeGuardStringDiffKey removes per-build XBS paths and source line numbers from
// diagnostic identities. The raw literal remains on IPSWStringFingerprint and therefore
// in lead evidence; normalization is used only for set/multiset comparison. Counts still
// matter: two MESSAGE_CHECK sites in one source file must not collapse to the one site
// present in the older build.
func normalizeGuardStringDiffKey(value string) string {
	value = appleBuildRootSourceRe.ReplaceAllString(value, "")
	value = sourceLineMarkerRe.ReplaceAllString(value, " <LINE>: ")
	value = sourceFileLineRe.ReplaceAllString(value, "$1:<LINE>")
	return printfIntConversionRe.ReplaceAllString(value, "%<INT>")
}

// isResourceLiteral reports whether a literal is a shipped resource rather than a
// runtime diagnostic. Resource blobs churn on every build and can never name a guard.
func isResourceLiteral(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "<") {
		return true
	}
	return cssRuleBlockRe.MatchString(value)
}

func classifyGuardString(value string) guardStringSignal {
	if isResourceLiteral(value) {
		return guardStringSignal{
			Class: "resource-literal", Score: 0.05,
			Why: "resource blob (stylesheet/markup) shipped by the image, not a diagnostic it emits",
		}
	}
	if isIdentifierLiteral(value) {
		return guardStringSignal{
			Class: GuardStringClassIdentifier, Score: 0.02,
			Why: "opaque identifier (UUID/hex digest) embedded by the image, not a diagnostic it emits",
		}
	}
	lower := strings.ToLower(value)
	sig := guardStringSignal{Class: GuardStringClassAdded, Score: 0.10, Why: "literal added in this build"}
	// Structured admission for the guard vocabulary: the literal must LOOK like a
	// diagnostic before a token in it is allowed to name a guard class.
	if printfConvRe.MatchString(value) || guardDiagnosticMarkerRe.MatchString(value) {
		for _, t := range guardStringTokens {
			if strings.Contains(lower, t.token) && t.score > sig.Score {
				sig = guardStringSignal{Class: t.class, Score: t.score, Why: "diagnostic token " + strconv.Quote(t.token)}
			}
		}
	}
	// The strongest shape by far: the message interpolates the operands AND shows the
	// arithmetic between them, i.e. it names the exact expression that overflowed. This
	// is what "dstRowBytes overflow: dstWidth=%zu * (bpp/8)=%u" looks like, and it is
	// what distinguishes a size-arithmetic guard from an ordinary error string.
	if printfConvRe.MatchString(value) && arithmeticExprRe.MatchString(value) && sig.Score >= 0.20 {
		sig.Score += 0.30
		sig.Class = "size-arithmetic-guard"
		sig.Why += "; interpolates operands around an arithmetic operator (names the guarded expression)"
	} else if printfConvRe.MatchString(value) && sig.Score >= 0.20 {
		sig.Score += 0.10
		sig.Why += "; interpolates the rejected value"
	}
	if sig.Score > 1 {
		sig.Score = 1
	}
	return sig
}

// parseIPSWStrings reads `ipsw dyld macho <cache> <image> --strings` output.
func parseIPSWStrings(image, output string) []IPSWStringFingerprint {
	var out []IPSWStringFingerprint
	seen := make(map[string]bool)
	section := ""
	for _, raw := range strings.Split(stripANSI(output), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "---") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			continue
		}
		m := ipswStringLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		// Only C string sections: Swift/ObjC metadata sections churn on every build and
		// would drown the channel in rebuild noise.
		if section != "" && !strings.Contains(strings.ToLower(section), "cstring") {
			continue
		}
		value := unescapeIPSWString(m[2])
		if strings.TrimSpace(value) == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, IPSWStringFingerprint{Image: image, Address: m[1], Value: value})
	}
	return out
}

func unescapeIPSWString(s string) string {
	if unquoted, err := strconv.Unquote(`"` + s + `"`); err == nil {
		return unquoted
	}
	r := strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\"`, `"`, `\\`, `\`)
	return r.Replace(s)
}

// collectIPSWImageStrings pulls one image's cstring section out of one cache.
func collectIPSWImageStrings(ctx context.Context, toolPath, cachePath, image string, input IPSWCrossVersionDiffInput) ([]IPSWStringFingerprint, error) {
	output, err := runIPSWCommand(ctx, input.CommandTimeout, toolPath, "dyld", "macho", cachePath, image, "--strings")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", image, err)
	}
	return parseIPSWStrings(image, output), nil
}

// A cstring "absent from <old build>" claim is only as good as the OLD-side collection
// it rests on, and today nothing proves that collection was complete. `ipsw dyld macho
// <cache> <image> --strings` exits 0 and returns PARTIAL output when the image's cstring
// data lives in a subcache that is missing from an incomplete extraction, so a degenerate
// old side is indistinguishable from a genuinely smaller old build - and every new-side
// literal then ships as "added".
//
// Measured (2026-09-05, iOS 23E246 -> 23E254): the row
// string-guard-webkit-the-number-of-enabled-static-rulesets-exceeds-th asserted absence
// from 23E246 for a literal that resolves at the SAME address 0x19f618cb3 in BOTH caches;
// the WebKit value sets are byte-identical (sha256 f521a3a1..., 33584 values each), so the
// channel should have emitted zero added_guard_string leads for that image.
//
// Fail closed: no proven baseline, no absence claim. This is the producer-side form of the
// standing rule that an absence claim needs a positive control proving the oracle could
// have said no.
const (
	// minStringBaselinePopulation is the new-side literal count below which the ratio
	// test carries no signal (a two-literal unit fixture is not a census); under it only
	// a completely empty old side is degenerate.
	minStringBaselinePopulation = 64
	// minStringBaselineRatioNum/Den: a point release cannot legitimately delete half of
	// an image's literals, so an old side under half the new side is a partial read.
	minStringBaselineRatioNum = 1
	minStringBaselineRatioDen = 2
)

// stringBaselineDegenerate is the pure predicate: can oldCount literals support an
// "absent from the old build" claim about an image that has newCount literals now?
func stringBaselineDegenerate(oldCount, newCount int) bool {
	if newCount <= 0 {
		return false
	}
	if oldCount <= 0 {
		return true
	}
	if newCount < minStringBaselinePopulation {
		return false
	}
	// old/new < Num/Den  <=>  old*Den < new*Num
	return oldCount*minStringBaselineRatioDen < newCount*minStringBaselineRatioNum
}

// countStringsPerImage is the per-image literal census both the gate and the evidence
// provenance read from.
func countStringsPerImage(fps []IPSWStringFingerprint) map[string]int {
	counts := make(map[string]int, 8)
	for _, s := range fps {
		counts[s.Image]++
	}
	return counts
}

// degenerateStringBaselineImages names the images whose old-side collection is too small
// to support any absence claim, so the skip is recorded in the run's typed admission
// record instead of vanishing silently.
func degenerateStringBaselineImages(oldStrings, newStrings []IPSWStringFingerprint) []string {
	oldCounts := countStringsPerImage(oldStrings)
	newCounts := countStringsPerImage(newStrings)
	var degenerate []string
	for image, newCount := range newCounts {
		if stringBaselineDegenerate(oldCounts[image], newCount) {
			degenerate = append(degenerate, image)
		}
	}
	sort.Strings(degenerate)
	return degenerate
}

// BuildIPSWStringDiffLeads emits one lead per literal present in the new build and absent
// from the old one. Removed literals are not leads: a deleted diagnostic says a path went
// away, which is not a patch marker for a bug that still ships.
func BuildIPSWStringDiffLeads(oldStrings, newStrings []IPSWStringFingerprint, input IPSWCrossVersionDiffInput) []LeadRef {
	input = applyIPSWLeadDefaults(input)
	old := make(map[string]int, len(oldStrings))
	oldByPrefix := make(map[string]string, len(oldStrings))
	for _, s := range oldStrings {
		old[s.Image+"\x00"+normalizeGuardStringDiffKey(s.Value)]++
		if key, ok := literalPrefixKey(s.Image, s.Value); ok {
			if _, seen := oldByPrefix[key]; !seen {
				oldByPrefix[key] = s.Value
			}
		}
	}
	oldCounts := countStringsPerImage(oldStrings)
	newCounts := countStringsPerImage(newStrings)
	var leads []LeadRef
	for _, s := range newStrings {
		diffKey := s.Image + "\x00" + normalizeGuardStringDiffKey(s.Value)
		if old[diffKey] > 0 {
			old[diffKey]--
			continue
		}
		// The gate lives HERE, at the claim site, so every caller of the exported
		// builder inherits it rather than only the in-package collector.
		if stringBaselineDegenerate(oldCounts[s.Image], newCounts[s.Image]) {
			continue
		}
		// Exact-membership alone reports every EDIT inside a literal as a brand-new
		// literal, and the evidence line then asserts "absent from <old>" about a string
		// that is demonstrably present there (measured: a 29-byte CSS append to an
		// 810-byte WebKit stylesheet claimed absence from 26.4.1 while the literal sits
		// at 0x19f6cbee2). Recover the old revision by nearest-neighbour prefix before
		// making any absence claim.
		prevValue, edited := "", false
		if key, ok := literalPrefixKey(s.Image, s.Value); ok {
			if cand, hit := oldByPrefix[key]; hit && cand != s.Value && literalsAreRevisions(cand, s.Value) {
				prevValue, edited = cand, true
			}
		}
		sig := classifyGuardString(s.Value)
		leadType := "added_guard_string"
		hypothesis := fmt.Sprintf(
			"%s gained the diagnostic %q in %s. Apple guards typically log the expression they protect, "+
				"so the function containing this literal is a patched leaf candidate. Resolve the xref to "+
				"the containing function, then audit the pre-patch build for the unguarded arithmetic.",
			shortImageName(s.Image), s.Value, input.NewVersion)
		evidence := fmt.Sprintf("cstring present in %s (%s) and absent from %s: %q [%s] "+
			"(old-side baseline for this image: %d literals collected vs %d new-side)",
			input.NewVersion, s.Address, input.OldVersion, s.Value, sig.Why,
			oldCounts[s.Image], newCounts[s.Image])
		if edited {
			inserted, removed := literalEdit(prevValue, s.Value)
			// The change is the DELTA, not the whole literal, so the delta is what gets
			// classified. A resource blob stays a resource blob either way.
			if sig.Class != GuardStringClassResource {
				sig = classifyGuardString(inserted)
			}
			leadType = "edited_guard_string"
			hypothesis = fmt.Sprintf(
				"%s EDITED an existing literal in %s rather than adding one: inserted %q, removed %q "+
					"(%d -> %d bytes). Diff the containing function across both builds; an edited literal is "+
					"only a patch marker if the inserted text names a new check.",
				shortImageName(s.Image), input.NewVersion, inserted, removed, len(prevValue), len(s.Value))
			evidence = fmt.Sprintf("cstring EDITED between %s and %s (%s): %d -> %d bytes; inserted %q; removed %q [%s]",
				input.OldVersion, input.NewVersion, s.Address, len(prevValue), len(s.Value), inserted, removed, sig.Why)
		}
		lead := LeadRef{
			ID: fmt.Sprintf("string-guard-%s-%s", sanitizeLeadIDPart(shortImageName(s.Image)),
				sanitizeLeadIDPart(truncateForID(s.Value))),
			Source:         "variantdiff-cstring",
			LeadType:       leadType,
			TargetBinary:   s.Image,
			TargetFunction: "",
			OldVersion:     input.OldVersion,
			NewVersion:     input.NewVersion,
			Hypothesis:     hypothesis,
			Evidence:       evidence,
			Confidence:     sig.Score,
			Rank:           sig.Score,
			Tags:           []string{"variantdiff", "cstring-diff", sig.Class},
			Metadata: map[string]string{
				"guard_string":         s.Value,
				"guard_string_class":   sig.Class,
				"guard_string_address": s.Address,
				"diff_channel":         "cstring",
				// Provenance for the absence claim: a reader can tell a real addition
				// from a thin old-side collection without re-running the diff.
				"old_side_literal_count": strconv.Itoa(oldCounts[s.Image]),
				"new_side_literal_count": strconv.Itoa(newCounts[s.Image]),
			},
		}
		leads = append(leads, lead)
	}
	sort.SliceStable(leads, func(i, j int) bool {
		if leads[i].Rank != leads[j].Rank {
			return leads[i].Rank > leads[j].Rank
		}
		return leads[i].ID < leads[j].ID
	})
	if input.MaxLeads > 0 && len(leads) > input.MaxLeads {
		leads = leads[:input.MaxLeads]
	}
	return leads
}

// editedLiteralPrefixLen is the fixed key width used to find an old revision of a literal.
// It is deliberately short (a long key cannot index the short literals that get edited);
// literalsAreRevisions supplies the precision the short key does not.
const editedLiteralPrefixLen = 16

func literalPrefixKey(image, value string) (string, bool) {
	if len(value) < editedLiteralPrefixLen {
		return "", false
	}
	return image + "\x00" + value[:editedLiteralPrefixLen], true
}

// literalsAreRevisions reports whether two literals are revisions of one another rather
// than two unrelated strings that happen to share a short prefix. The test is containment
// of the SHORTER revision: its common prefix plus common suffix with the longer one must
// cover at least 90% of it, which an unrelated string sharing a 16-byte prefix will not do.
func literalsAreRevisions(a, b string) bool {
	shorter := len(a)
	if len(b) < shorter {
		shorter = len(b)
	}
	if shorter < editedLiteralPrefixLen {
		return false
	}
	inserted, removed := literalEdit(a, b)
	overlap := shorter - len(removed)
	if len(b) < len(a) {
		overlap = shorter - len(inserted)
	}
	return overlap*10 >= shorter*9
}

// literalEdit returns the exact bytes inserted into and removed from oldValue to produce
// newValue, using the common prefix and common suffix as the anchors.
func literalEdit(oldValue, newValue string) (inserted, removed string) {
	p := 0
	for p < len(oldValue) && p < len(newValue) && oldValue[p] == newValue[p] {
		p++
	}
	s := 0
	for s < len(oldValue)-p && s < len(newValue)-p &&
		oldValue[len(oldValue)-1-s] == newValue[len(newValue)-1-s] {
		s++
	}
	return newValue[p : len(newValue)-s], oldValue[p : len(oldValue)-s]
}

// collectGuardStringDiffLeads runs the channel across every target image.
//
// Failures are per-image and non-fatal: a cache where --strings is unavailable must
// degrade to "no string leads", never fail the whole diff, because the function channel
// still has to run.
// It returns the leads plus the images whose old-side baseline was too degenerate to
// support an absence claim; the caller records those in the run's admission record so a
// partial collection is visible instead of silently becoming "everything is new".
func collectGuardStringDiffLeads(ctx context.Context, toolPath, oldCache, newCache string, input IPSWCrossVersionDiffInput) ([]LeadRef, []string) {
	if strings.TrimSpace(toolPath) == "" || len(input.TargetImages) == 0 {
		return nil, nil
	}
	var oldAll, newAll []IPSWStringFingerprint
	for _, image := range input.TargetImages {
		// Claim-site twin of the LC_UUID pre-gate in the diff driver: an image whose
		// LC_UUID is equal on both caches was not rebuilt, so it cannot have gained a
		// literal. Any "added" literal there is a collector artifact (measured: IMCore
		// GroupPhotoImage, 2457 old vs 2584 new literals from byte-identical images).
		if imageUnchangedByUUID(readIPSWImageUUID(ctx, toolPath, oldCache, image, input), readIPSWImageUUID(ctx, toolPath, newCache, image, input)) {
			continue
		}
		oldOne, err := collectIPSWImageStrings(ctx, toolPath, oldCache, image, input)
		if err != nil {
			continue
		}
		newOne, err := collectIPSWImageStrings(ctx, toolPath, newCache, image, input)
		if err != nil {
			continue
		}
		oldAll = append(oldAll, oldOne...)
		newAll = append(newAll, newOne...)
	}
	if len(newAll) == 0 {
		return nil, nil
	}
	return BuildIPSWStringDiffLeads(oldAll, newAll, input), degenerateStringBaselineImages(oldAll, newAll)
}

// imageUnchangedByUUID is true only when both LC_UUIDs resolved and are equal; an
// unresolved side fails open so a missing probe never hides a real change.
func imageUnchangedByUUID(oldUUID, newUUID string) bool {
	oldUUID, newUUID = strings.TrimSpace(oldUUID), strings.TrimSpace(newUUID)
	return oldUUID != "" && strings.EqualFold(oldUUID, newUUID)
}

func shortImageName(image string) string {
	image = strings.TrimSpace(image)
	if idx := strings.LastIndex(image, "/"); idx >= 0 && idx+1 < len(image) {
		return image[idx+1:]
	}
	return image
}

func truncateForID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 48 {
		value = value[:48]
	}
	return value
}

var leadIDUnsafeRe = regexp.MustCompile(`[^a-z0-9]+`)

func sanitizeLeadIDPart(value string) string {
	value = leadIDUnsafeRe.ReplaceAllString(strings.ToLower(value), "-")
	return strings.Trim(value, "-")
}
