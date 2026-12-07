// Package huntstrategy ingests our existing research corpus (the memory index,
// the Apple bounty ledger, and the methodology feedback notes) so the autonomous
// hunting agents are grounded in what we already found, submitted, and proved
// dead — instead of reinventing the wheel and re-hunting work we already shipped.
package huntstrategy

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// corpusFiles are the highest-signal, compact files in the research corpus:
//   - MEMORY.md          : the index, one line per finding (the dot-connecting map)
//   - project_apple_bounty.md : the submission ledger (what we sent + Apple verdicts)
//   - feedback_*.md       : methodology / standing / anti-pattern notes
//
// We deliberately do NOT slurp all ~220 memory files into every prompt; the index +
// ledger + feedback are the authoritative, bounded summary the agents need.
var corpusFiles = []string{"MEMORY.md", "project_apple_bounty.md"}

// CorpusDir resolves the research-corpus directory. Override with
// APPLEWORM_RESEARCH_CORPUS; default is the per-user Claude memory dir (present on both
// rhyno and the M2). Returns "" if nothing is found (callers degrade gracefully).
func CorpusDir() string {
	if v := strings.TrimSpace(os.Getenv("APPLEWORM_RESEARCH_CORPUS")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	d := filepath.Join(home, ".claude", "projects", "-Users-user-Source-research-apple", "memory")
	if fi, err := os.Stat(d); err == nil && fi.IsDir() {
		return d
	}
	return ""
}

const digestCap = 16000 // ~16 KB injected into a prompt is plenty; keep prompts lean

var (
	digMu     sync.Mutex
	digCache  string
	digModSum int64
)

// Digest returns the prompt-injection block: the prior-research corpus the hunting
// agents must connect dots across. Cached, refreshed when the corpus changes. Empty
// string if no corpus is present (the agent then runs as before, just ungrounded).
func Digest() string {
	dir := CorpusDir()
	if dir == "" {
		return ""
	}
	digMu.Lock()
	defer digMu.Unlock()

	// cheap freshness key: sum of mod-times of the tracked files + feedback dir
	var modSum int64
	var paths []string
	for _, f := range corpusFiles {
		paths = append(paths, filepath.Join(dir, f))
	}
	if fbs, err := filepath.Glob(filepath.Join(dir, "feedback_*.md")); err == nil {
		paths = append(paths, fbs...)
	}
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			modSum += fi.ModTime().UnixNano()
		}
	}
	if digCache != "" && modSum == digModSum {
		return digCache
	}

	var b strings.Builder
	b.WriteString("PRIOR RESEARCH CORPUS — our own findings, submissions, and dead-ends. CONNECT DOTS across this; do NOT reinvent. Hard rules drawn from it:\n")
	b.WriteString("- NEVER re-hunt or re-submit a finding already marked SUBMITTED/PENDING in the bounty ledger (resubmission = standing strike).\n")
	b.WriteString("- NEVER pursue a surface marked DEAD / REJECTED / DO-NOT-SUBMIT / NEG — those walls are proven; pivot.\n")
	b.WriteString("- File METADATA (paths, filenames, timestamps, xattr-derived) is NOT TCC-protected per Apple's 2026-05-01 ruling: privacy-metadata leaks are policy-dead. Pursue file CONTENTS or non-file state only.\n")
	b.WriteString("- FAVOR our proven win-classes: parser memory-safety (ImageIO/AppleEXR, ModelIO/USD HdMeshUtil, the binary crate) and corecrypto/CryptoKitPrivate (cche) — and the UNFIXED SIBLINGS of those patched functions.\n\n")

	for _, f := range corpusFiles {
		data, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			continue
		}
		b.WriteString("===== " + f + " =====\n")
		b.WriteString(string(data))
		b.WriteString("\n\n")
		if b.Len() > digestCap {
			break
		}
	}

	out := b.String()
	if len(out) > digestCap {
		out = out[:digestCap] + "\n…[corpus truncated; full detail in the memory dir]…\n"
	}
	digCache = out
	digModSum = modSum
	_ = time.Now // (no wall-clock dependence; freshness is mod-time based)
	return out
}

// DeadAndSubmittedSlugs scans the memory index + bounty ledger for finding tokens
// marked DEAD / REJECTED / SUBMITTED / DO-NOT-SUBMIT and returns distinctive
// lowercase substrings to seed tuning.DeadSurfaces — so the dead-list is DERIVED
// from our corpus, not hand-maintained. Best-effort; empty on no corpus.
func DeadAndSubmittedSlugs() []string {
	dir := CorpusDir()
	if dir == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range corpusFiles {
		data, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			up := strings.ToUpper(line)
			if !strings.Contains(up, "DEAD") && !strings.Contains(up, "REJECTED") &&
				!strings.Contains(up, "SUBMITTED") && !strings.Contains(up, "DO NOT SUBMIT") &&
				!strings.Contains(up, "DO-NOT-SUBMIT") {
				continue
			}
			for _, tok := range extractSlugs(line) {
				if !seen[tok] {
					seen[tok] = true
					out = append(out, tok)
				}
			}
		}
	}
	return out
}

// extractSlugs pulls distinctive lead/component tokens from a corpus line: the
// kebab/snake identifiers and CamelCase function names that the variant seeder uses
// as lead IDs. Skips short/common words to avoid over-broad dead-listing.
func extractSlugs(line string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		w := cur.String()
		cur.Reset()
		lw := strings.ToLower(w)
		if len(w) < 6 {
			return
		}
		// only keep multi-part identifiers (have - or _) or CamelCase function names —
		// these are specific enough not to nuke a whole bug class.
		hasSep := strings.ContainsAny(w, "-_")
		hasUpperInner := w != lw && w != strings.ToUpper(w)
		if hasSep || hasUpperInner {
			out = append(out, lw)
		}
	}
	for _, r := range line {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}
