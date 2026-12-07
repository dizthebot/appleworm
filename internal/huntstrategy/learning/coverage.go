package learning

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Win-class coverage. After 100+ cycles the bandit's history favors the surface it already crashed
// (fuzz:exr); the newer high-payout classes (TCC, type-confusion, file-read, ...) have little/no
// history and get explored only at the epsilon rate. CoverageSummary classifies every recorded
// attempt into the fixed win-class menu and surfaces the UNDER-EXPLORED ones so the cycle prompt can
// prioritize breadth mechanically, not just by suggestion.
type classMatcher struct {
	name string
	re   *regexp.Regexp
}

const GenericParserCoverageClass = "parser-memory-safety"
const RenderMaterializationCoverageClass = "render-materialization"

// DeferredMetadataTrustInversionClass: metadata that authorizes a deferred write (checksum
// start/stuff, a fixup or relocation, a length backpatch) is validated in one coordinate frame and
// consumed in another, after the bytes it lands on were already trusted by an earlier consumer.
// Check and use are separated by normal processing stages, not a thread race.
const DeferredMetadataTrustInversionClass = "deferred-metadata-trust-inversion"

var winClasses = []classMatcher{
	{"browser-sandbox-escape", regexp.MustCompile(`(?i)browser-sandbox-escape|browser.*sandbox.*escape|safari.*webcontent|webkit.*webcontent|webcontent.*gpu|gpu.*broker|browser.*sandbox.*chain`)},
	{"wireless-proximity-0click", regexp.MustCompile(`(?i)wireless-proximity-0click|wireless.*proximity|awdl|airdrop|wirelessprox|rapportd|continuity`)},
	{"0-click-proximity-parser", regexp.MustCompile(`(?i)0-click-proximity-parser|zero-click.*proximity`)},
	{"0-click-victim-artifact-template", regexp.MustCompile(`(?i)0-click-victim-artifact-template|zero-click.*victim|thumbnail-zero-click`)},
	{RenderMaterializationCoverageClass, regexp.MustCompile(`(?i)render-materialization|materiali[sz]ation|path.*raster|rasteri[sz]|glyph.*render|thumbnail.*render|caller-parameter-geometry|destination geometry|cgpath|aa_render|cgcontextdraw|pdf.*render`)},
	{"kernel-memory-corruption", regexp.MustCompile(`(?i)kernel-memory-corruption|kernel.*memory.*corruption|xnu.*uaf|iokit.*external|kext.*iokit`)},
	{"kernel-primitive-conversion", regexp.MustCompile(`(?i)kernel-primitive-conversion|kernel.*primitive.*conversion|target-flag.*kernel`)},
	{"kernel-groom-matrix", regexp.MustCompile(`(?i)kernel-groom-matrix|iosurface.*pipe.*port.*groom|kernel.*groom`)},
	{"kernel-grammar-harness", regexp.MustCompile(`(?i)kernel-grammar-harness|syzkaller.*kernel|syscall.*grammar`)},
	{"kernel-reachability-workflow", regexp.MustCompile(`(?i)kernel-reachability-workflow|kernel-door|selector-map-before-handler`)},
	{"mach-port-primitive-conversion", regexp.MustCompile(`(?i)mach-port-primitive-conversion|mach-port-oriented|mach.*port.*kernel.*pivot`)},
	{"heap-grooming", regexp.MustCompile(`(?i)heap-grooming|heap.*grooming|mach.*ool.*escalation`)},
	{"xpc-jop-sandbox-pivot", regexp.MustCompile(`(?i)xpc-jop-sandbox-pivot|jop.*sandbox.*pivot`)},
	{"entitlement-confused-deputy", regexp.MustCompile(`(?i)entitlement-confused-deputy|task-port-entitlement|entitlement.*overgrant`)},
	{"pcc-boundary-impact", regexp.MustCompile(`(?i)pcc-boundary-impact|private cloud compute|pcc.*request`)},
	{"sandbox-escape", regexp.MustCompile(`(?i)(^|[^a-z0-9])sandbox-escape([^a-z0-9]|$)|sandbox.*escape`)},
	{"tcc/sandbox-data", regexp.MustCompile(`(?i)sideeffect|tcc|sandbox|privacy|protected.?data|mdquery|spotlight|location|contacts|calendar|photos|fsevents|wherefrom`)},
	{"integer-overflow", regexp.MustCompile(`(?i)overflow|dimprod|underflow|trunc|wrap`)},
	{"type-confusion", regexp.MustCompile(`(?i)confus|unarchive|coder|deserial|isa|vtable`)},
	{"file-read/traversal", regexp.MustCompile(`(?i)traversal|file.?read|symlink|\bpath\b|confused.?deput`)},
	{"spoofed-injection", regexp.MustCompile(`(?i)spoof|inject|\bframe\b|nan|awdl|audit.?token|entitle`)},
	{"race-toctou", regexp.MustCompile(`(?i)race|toctou|double.?fetch`)},
	{"info-leak/aslr", regexp.MustCompile(`(?i)leak|aslr|uninit|disclos|slide`)},
	{"privileged-sink", regexp.MustCompile(`(?i)sink|privesc|priv-|escalat`)},
	{"memory-safety-codec", regexp.MustCompile(`(?i)fuzz:|exr|usd|ktx|image|audio|codec|mesh|crashwatch`)},
	{GenericParserCoverageClass, regexp.MustCompile(`(?i)parser-memory-safety|llm-directed-parser-triage|reachable-parser-hot-target`)},
	// Focus rotation and reward routing already use auth-bypass / mie-bypass as
	// first-class high-payout lanes. Keep the coverage vocabulary in sync so
	// observe calls from those lanes do not write an outcome and then drop the
	// coverage cell as invalid-class.
	{"auth-bypass", regexp.MustCompile(`(?i)auth-bypass|auth bypass|authorization bypass|authentication bypass|auth-state-machine`)},
	{"mie-bypass", regexp.MustCompile(`(?i)mie-bypass|mitigation-bypass|mitigation bypass|memory integrity enforcement`)},
	// Object-lifetime / use-after-free family. APPENDED LAST ON PURPOSE: every matcher above still
	// wins its inputs unchanged (`xnu.*uaf` stays kernel-memory-corruption, `sandbox.*escape` stays
	// sandbox-escape), so this entry can only convert inputs that classify() previously answered
	// "other" — i.e. it is provably additive against the existing census. Derived, not guessed: the
	// live outcome ledger carries 53 `uaf`, 18 `use-after-free` and 13 `cross-thread-nonatomic-refcount`
	// rows whose class had no admissible home, so every node-lifetime audit (NFS `_nfs_nget` /
	// `_nfs_vnop_reclaim`, CVE-2026-43686) was invisible to the class census that CLAUDE.md's wall
	// record field (b) "bug classes NOT attempted" is computed from.
	{"lifetime-uaf", regexp.MustCompile(`(?i)lifetime|use.?after.?free|\buaf\b|refcount|reclaim|publication.?order|double.?free`)},
	// Deferred-metadata trust inversion (PwnEscape, 2026-10-16). APPENDED LAST for the same reason
	// as lifetime-uaf: "semantic-toctou" and "double-fetch" stay race-toctou, so this entry only
	// converts inputs that previously classified as "other".
	{DeferredMetadataTrustInversionClass, regexp.MustCompile(`(?i)deferred-metadata|trust-inversion|deferred.?writer|checksum.?offload|csum.?(start|offset|stuff)`)},
}

// CoverageClassNames returns the admissible coverage class vocabulary in matcher order. Exported so
// a rejected write can NAME the vocabulary it was measured against instead of leaving the caller to
// guess; the list is derived from winClasses so the two can never drift.
func CoverageClassNames() []string {
	names := make([]string, 0, len(winClasses))
	for _, c := range winClasses {
		names = append(names, c.name)
	}
	return names
}

// AdmissibleCoverageClass maps free-form class candidates (a research cue's BugClass, its id,
// title, component) onto the admissible coverage vocabulary. Producers that EMIT `-class` into a
// lease/observe command must route through this so the emitted value is one RecordCoverageScopedReason
// accepts; passing a cue's raw BugClass verbatim (e.g. "xpc-lifetime-confusion",
// "bounty-multiplier-differential") wrote an outcome row with no coverage cell (invalid-class).
// Exact vocabulary hits win in candidate order; otherwise the first candidate the win-class matchers
// classify wins. Returns "" when nothing maps, so callers can choose an explicit fallback.
func AdmissibleCoverageClass(candidates ...string) string {
	for _, c := range candidates {
		if validCoverageClass(c) {
			return strings.TrimSpace(c)
		}
	}
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if got := classify(c); got != "other" {
			return got
		}
	}
	return ""
}

var (
	classifyCache   = map[string]string{}
	classifyCacheMu sync.RWMutex
)

func classify(surface string) string {
	surface = strings.ToLower(strings.TrimSpace(surface))
	classifyCacheMu.RLock()
	if cached, ok := classifyCache[surface]; ok {
		classifyCacheMu.RUnlock()
		return cached
	}
	classifyCacheMu.RUnlock()
	for _, c := range winClasses {
		if c.re.MatchString(surface) {
			classifyCacheMu.Lock()
			classifyCache[surface] = c.name
			classifyCacheMu.Unlock()
			return c.name
		}
	}
	classifyCacheMu.Lock()
	classifyCache[surface] = "other"
	classifyCacheMu.Unlock()
	return "other"
}

// CoverageSummary returns a prompt block: attempts per win-class, with the never/under-tried ones
// called out first so the cycle picks one of them. Under-explored classes are ranked by a combined EV
// signal (VerdictRealizedFactor * LearnedClassFactor) so high-payout unproven lanes (e.g., browser sandbox
// escape, wireless proximity) surface ahead of lower-EV ones.
func CoverageSummary() string {
	counts := map[string]int{}
	for _, c := range winClasses {
		counts[c.name] = 0 // ensure every class shows, even at 0
	}
	total := 0
	for _, c := range loadCoverage() {
		if _, ok := counts[c.Class]; !ok {
			continue
		}
		counts[c.Class] += c.Attempts
		total += c.Attempts
	}
	// Legacy fallback for tests or pre-coverage data roots with outcomes.jsonl only.
	if total == 0 {
		for _, e := range readAllCached() {
			counts[classify(e.Surface)]++
		}
	}
	now := time.Now().Unix()
	type kv struct {
		name     string
		n        int
		evFactor float64
	}
	var rows []kv
	for _, c := range winClasses {
		class := c.name
		evFactor := VerdictRealizedFactor(class) * LearnedClassFactor(class, now)
		rows = append(rows, kv{class, counts[class], evFactor})
	}
	// Primary sort: fewest attempts. Secondary sort: highest EV factor (realized verdict * learned class).
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].n != rows[j].n {
			return rows[i].n < rows[j].n
		}
		return rows[i].evFactor > rows[j].evFactor
	})
	var under []string
	for _, r := range rows {
		if r.n < 3 {
			under = append(under, fmt.Sprintf("%s (ev%.2f)", r.name, r.evFactor))
		}
	}
	var b strings.Builder
	b.WriteString("WIN-CLASS COVERAGE — attempts per high-payout class (the bandit over-favors what already crashed; spread out).\n")
	for _, r := range rows {
		b.WriteString(fmt.Sprintf("- %s: %d ev%.2f\n", r.name, r.n, r.evFactor))
	}
	if len(under) > 0 {
		b.WriteString("UNDER-EXPLORED (PREFER one of these this cycle, high ev first): " + strings.Join(under, ", ") + "\n")
	}
	return b.String()
}
