package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// A macOS release can ship two builds of one version (the full installer and the ipsw), and the
// variant manifest lists the newest first. Every pair resolver returned the FIRST same-version
// entry, so a row whose kernel diff was already produced from the second build resolved a pair
// with no staged kernelcache and sat in variant-needs-diff / missing-version-cache forever.
//
// The preference below applies to KERNEL inputs only. Dyld/userspace resolution keeps chain
// order (appleCVEMacOSVersionBuildPairForVersion, appleCVEMacOSAdjacentVariantBuildPair): for
// those, the first entry is the build whose dyld shared cache is staged.

// appleCVEMacOSKernelPreferredChainPair returns the first same-version chain entry whose kernel
// inputs are staged, with its predecessor. The predecessor gets the same preference: among
// entries sharing the predecessor's version, a kernel-ready one replaces an unstaged one.
// ok is false when no same-version entry is kernel-ready (callers fall back to chain order).
func appleCVEMacOSKernelPreferredChainPair(version string) (current, prior appleCVEMacOSVariantChainEntry, ok bool) {
	targets, readable := appleCVEMacOSVariantChain()
	if !readable {
		return current, prior, false
	}
	want := normalizeAppleCVEVariantVersion(version)
	for i, entry := range targets {
		if !appleCVEVersionSameLine(entry.Version, want) || !appleCVEVariantKernelBuildReady(entry.Build) {
			continue
		}
		p := appleCVEMacOSVariantPredecessorIndex(targets, i)
		if p < 0 {
			continue
		}
		prior = targets[p]
		if !appleCVEVariantKernelBuildReady(prior.Build) {
			priorVersion := normalizeAppleCVEVariantVersion(prior.Version)
			for j, sibling := range targets {
				if j != p && normalizeAppleCVEVariantVersion(sibling.Version) == priorVersion && appleCVEVariantKernelBuildReady(sibling.Build) {
					prior = sibling
					break
				}
			}
		}
		return entry, prior, true
	}
	return current, prior, false
}

// appleCVEMacOSKernelBuildPairForVersion is appleCVEMacOSVersionBuildPairForVersion for kernel
// inputs. Byte-identical to it when no same-version entry is kernel-ready.
func appleCVEMacOSKernelBuildPairForVersion(version string) (currentVersion, currentBuild, priorVersion, priorBuild string) {
	if current, prior, ok := appleCVEMacOSKernelPreferredChainPair(version); ok {
		return strings.TrimSpace(current.Version), strings.TrimSpace(current.Build),
			strings.TrimSpace(prior.Version), strings.TrimSpace(prior.Build)
	}
	return appleCVEMacOSVersionBuildPairForVersion(version)
}

// appleCVEMacOSKernelAdjacentBuildPair is appleCVEMacOSAdjacentVariantBuildPair for kernel
// inputs (old, new, ok). Byte-identical to it when no same-version entry is kernel-ready.
func appleCVEMacOSKernelAdjacentBuildPair(version string) (string, string, bool) {
	if current, prior, ok := appleCVEMacOSKernelPreferredChainPair(version); ok {
		return strings.TrimSpace(prior.Build), strings.TrimSpace(current.Build), true
	}
	return appleCVEMacOSAdjacentVariantBuildPair(version)
}

// appleCVEKernelDiffArtifactPath is the one definition of where the kernel differ writes the
// artifact for an old/new build pair (scripts/variant-kernel-diff.py: <diff_dir>/<pair_key>.txt).
func appleCVEKernelDiffArtifactPath(priorBuild, currentBuild string) string {
	return filepath.Join("work", "variant-kernel", "diff", priorBuild+"__"+currentBuild+".txt")
}

// Typed skip reasons for the kernel join. Gates and tests key off these constants.
const (
	autoDiffJoinSkipKernelNoPair          = "kernel row has no resolvable kernel build pair"
	autoDiffJoinSkipKernelNoArtifact      = "no kernel diff artifact for the resolved pair"
	autoDiffJoinSkipKernelArtifactInvalid = "kernel diff artifact is not a variant-kernel-diff artifact"
	autoDiffJoinSkipKernelNoKextLine      = "kernel diff artifact has no FUNC-DIFF line for the target kext"
	autoDiffJoinSkipKernelNoSemantic      = "kernel diff reports semantic=0 for the target kext"
)

var (
	appleCVEKernelFuncDiffHeaderRE = regexp.MustCompile(`^# XNU-CORE FUNC-DIFF (\S+): .*\bsemantic=(\d+)`)
	appleCVEKernelFuncDiffRowRE    = regexp.MustCompile(`^[+-]\d+\s+\d+->\d+\s+\S+\s+(\S+)\s+funcs=`)
)

// appleCVEKernelKextDiff is one kext's section of a variant-kernel-diff artifact.
type appleCVEKernelKextDiff struct {
	Semantic            int
	CodegenContaminated bool
	Functions           []string
}

// appleCVEParseKernelFuncDiff reads every `# XNU-CORE FUNC-DIFF <bundle id>:` section: its
// semantic count, the structured codegen-contamination counter, and the changed-function rows
// that follow it. A section ends at the next `# ` header, except the kext's own
// `# XNU-CORE CODEGEN-CONTAMINATED` note.
func appleCVEParseKernelFuncDiff(data string) map[string]*appleCVEKernelKextDiff {
	out := map[string]*appleCVEKernelKextDiff{}
	var current *appleCVEKernelKextDiff
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if m := appleCVEKernelFuncDiffHeaderRE.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[2])
			current = &appleCVEKernelKextDiff{Semantic: n}
			out[m[1]] = current
			continue
		}
		if current == nil {
			continue
		}
		if strings.HasPrefix(line, "# ") && !strings.HasPrefix(line, "# XNU-CORE CODEGEN-CONTAMINATED") {
			current = nil
			continue
		}
		if line == "XNU_CORE_FUNC_CODEGEN_CONTAMINATED=1" {
			current.CodegenContaminated = true
			continue
		}
		if m := appleCVEKernelFuncDiffRowRE.FindStringSubmatch(line); m != nil {
			current.Functions = append(current.Functions, m[1])
		}
	}
	return out
}

// appleCVEKernelFuncDiffParses counts real read+parse passes over a FUNC-DIFF artifact; the
// memo below makes it one per (path, size, mtime) for the process lifetime.
var appleCVEKernelFuncDiffParses atomic.Int64

type appleCVEKernelFuncDiffCacheEntry struct {
	size     int64
	modTime  time.Time
	sections map[string]*appleCVEKernelKextDiff // nil when the file is not a kernel-diff artifact
}

var (
	appleCVEKernelFuncDiffCacheMu sync.Mutex
	appleCVEKernelFuncDiffCache   = map[string]appleCVEKernelFuncDiffCacheEntry{}
)

func appleCVEKernelFuncDiffCacheReset() {
	appleCVEKernelFuncDiffCacheMu.Lock()
	appleCVEKernelFuncDiffCache = map[string]appleCVEKernelFuncDiffCacheEntry{}
	appleCVEKernelFuncDiffCacheMu.Unlock()
}

// appleCVEKernelFuncDiffForPath returns the parsed FUNC-DIFF sections of the artifact at path,
// memoized by (path, size, mtime) like the host-inventory loader. ok is false when the file is
// missing, empty, or lacks the variant-kernel-diff magic. Callers must not mutate the result.
func appleCVEKernelFuncDiffForPath(path string) (map[string]*appleCVEKernelKextDiff, bool) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return nil, false
	}
	appleCVEKernelFuncDiffCacheMu.Lock()
	defer appleCVEKernelFuncDiffCacheMu.Unlock()
	if c, hit := appleCVEKernelFuncDiffCache[path]; hit && c.size == st.Size() && c.modTime.Equal(st.ModTime()) {
		return c.sections, c.sections != nil
	}
	entry := appleCVEKernelFuncDiffCacheEntry{size: st.Size(), modTime: st.ModTime()}
	if data, err := os.ReadFile(path); err == nil {
		appleCVEKernelFuncDiffParses.Add(1)
		if strings.HasPrefix(strings.TrimSpace(string(data)), appleCVEKernelArtifactMagic) {
			entry.sections = appleCVEParseKernelFuncDiff(string(data))
		}
	}
	appleCVEKernelFuncDiffCache[path] = entry
	return entry.sections, entry.sections != nil
}

// autoDiffJoinKernelMatch is a kernel row's join against an existing kernel diff artifact.
type autoDiffJoinKernelMatch struct {
	Artifact  string
	Pair      string
	Matched   []string
	Unmatched []string
	Semantic  map[string]int
	Functions map[string][]string
	Codegen   []string
}

// autoDiffJoinKernelRow joins a kernel-target row to the diff artifact of the pair the shared
// helper resolves. It returns a typed skip reason when the row must not join.
func autoDiffJoinKernelRow(row intelligence.AppleCVEMatrixRow, targets []string) (autoDiffJoinKernelMatch, string) {
	var match autoDiffJoinKernelMatch
	_, currentBuild, _, priorBuild := appleCVEMacOSKernelBuildPairForVersion(row.Version)
	if currentBuild == "" || priorBuild == "" {
		return match, autoDiffJoinSkipKernelNoPair
	}
	match.Artifact = appleCVEKernelDiffArtifactPath(priorBuild, currentBuild)
	match.Pair = priorBuild + "__" + currentBuild
	var data []byte
	for _, candidate := range appleCVEVariantPathCandidates(match.Artifact) {
		if b, err := os.ReadFile(candidate); err == nil && len(b) > 0 {
			data = b
			break
		}
	}
	if len(data) == 0 {
		return match, autoDiffJoinSkipKernelNoArtifact
	}
	if !strings.HasPrefix(strings.TrimSpace(string(data)), appleCVEKernelArtifactMagic) {
		return match, autoDiffJoinSkipKernelArtifactInvalid
	}
	sections := appleCVEParseKernelFuncDiff(string(data))
	match.Semantic = map[string]int{}
	match.Functions = map[string][]string{}
	sawLine := false
	for _, target := range targets {
		section, ok := sections[target]
		if !ok {
			match.Unmatched = append(match.Unmatched, target)
			continue
		}
		sawLine = true
		if section.Semantic <= 0 {
			match.Unmatched = append(match.Unmatched, target)
			continue
		}
		match.Matched = append(match.Matched, target)
		match.Semantic[target] = section.Semantic
		match.Functions[target] = section.Functions
		if section.CodegenContaminated {
			match.Codegen = append(match.Codegen, target)
		}
	}
	if len(match.Matched) == 0 {
		if sawLine {
			return match, autoDiffJoinSkipKernelNoSemantic
		}
		return match, autoDiffJoinSkipKernelNoKextLine
	}
	return match, ""
}

// autoDiffJoinKernelEvidence is the typed KEY: value block for a kernel join. Header fields
// match autoDiffJoinEvidence; the KERNEL_* fields name the artifact and the changed functions.
func autoDiffJoinKernelEvidence(version string, targets []string, m autoDiffJoinKernelMatch) string {
	var semantic, functions []string
	for _, target := range m.Matched {
		semantic = append(semantic, fmt.Sprintf("%s=%d", target, m.Semantic[target]))
		for _, fn := range m.Functions[target] {
			functions = append(functions, target+":"+fn)
		}
	}
	return strings.Join([]string{
		"AUTO_DIFF_JOIN: " + appleCVEAutoDiffJoinEvidenceVersion,
		"JOIN_VERSION: " + version,
		autoDiffJoinEvidenceField("TARGET_IMAGES", targets),
		autoDiffJoinEvidenceField("MATCHED_IMAGES", m.Matched),
		autoDiffJoinEvidenceField("UNMATCHED_TARGET_IMAGES", m.Unmatched),
		"KERNEL_DIFF_ARTIFACT: " + filepath.ToSlash(m.Artifact),
		"KERNEL_PAIR: " + m.Pair,
		autoDiffJoinEvidenceField("KERNEL_SEMANTIC", semantic),
		autoDiffJoinEvidenceField("KERNEL_CHANGED_FUNCTIONS", functions),
		autoDiffJoinEvidenceField("KERNEL_CODEGEN_CONTAMINATED", m.Codegen),
	}, "\n")
}

var (
	appleCVEKernelDiffEvidenceRE = regexp.MustCompile(`work/variant-kernel/diff/[A-Za-z0-9_.\-]+\.txt`)
	appleCVEKernelDiffVersionsRE = regexp.MustCompile(`\bold_version=(\S*)\s+new_version=(\S*)`)
)

// appleCVEVersionTuple reads a dotted release ("26.6" -> 26,6,0). ok is false for anything else.
func appleCVEVersionTuple(version string) (t [3]int, ok bool) {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) == 0 || len(parts) > 3 {
		return t, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return t, false
		}
		t[i] = n
	}
	return t, true
}

// appleCVEKernelDiffPairNotBracketing reports a typed refusal when `diffed` evidence names a
// variant-kernel diff artifact whose OLD build is not strictly before the row's fixed release.
// Such a pair is post-fix and cannot contain the patch (CVE-2026-28982: a 26.6 row diffed on
// the 26.6.1 -> 26.6.2 pair). The artifact header (old_version=/new_version=) is the authority;
// an unreadable artifact or version is not judged here (existing file-ref checks own that).
func appleCVEKernelDiffPairNotBracketing(evidence, rowVersion string) string {
	rv, ok := appleCVEVersionTuple(rowVersion)
	if !ok {
		return ""
	}
	for _, rel := range appleCVEKernelDiffEvidenceRE.FindAllString(evidence, -1) {
		data, err := os.ReadFile(rel)
		if err != nil {
			continue
		}
		head := string(data)
		if len(head) > 4096 {
			head = head[:4096]
		}
		m := appleCVEKernelDiffVersionsRE.FindStringSubmatch(head)
		if m == nil {
			continue
		}
		// A pre-release old build (letter-suffixed, e.g. 26B5112a) is labelled with the
		// release version it became, so its label cannot prove the pair is post-fix.
		if appleCVEPreReleaseBuildRE.MatchString(strings.SplitN(filepath.Base(rel), "__", 2)[0]) {
			continue
		}
		ov, ok := appleCVEVersionTuple(m[1])
		if !ok {
			continue
		}
		for i := 0; i < 3; i++ {
			if ov[i] != rv[i] {
				if ov[i] > rv[i] {
					return fmt.Sprintf("diff-pair-version-mismatch: %s old_version=%s is not before row fixed release %s; the pair is post-fix", rel, m[1], rowVersion)
				}
				break
			}
			if i == 2 {
				return fmt.Sprintf("diff-pair-version-mismatch: %s old_version=%s is not before row fixed release %s; the pair is post-fix", rel, m[1], rowVersion)
			}
		}
	}
	return ""
}

var appleCVEPreReleaseBuildRE = regexp.MustCompile(`^\d+[A-Z]\d{3,4}[a-z]$`)
