package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// The evolving crasher corpus: when an attempt produces a runtime artifact, the
// INPUT is promoted here so future batches mutate from known-interesting bytes (the
// AFL corpus model). This is the compounding-memory piece APPLEWORM lacked — each crash
// makes the next hunt START closer to the fault instead of from the base seed.

const corpusCapPerFormat = 256 // keep the freshest N distinct crashers per format

var corpusMu sync.Mutex

func corpusDir(format string) string { return dataPath("corpus", safeName(format)) }

func safeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// PromoteCrasher stores a crasher input under its format pool, deduped by content
// hash. Returns true if newly added (false = already known). Enforces a per-format
// cap by evicting the oldest seeds.
func PromoteCrasher(format string, input []byte, note string) (bool, error) {
	if len(input) == 0 {
		return false, nil
	}
	sum := sha256.Sum256(input)
	name := hex.EncodeToString(sum[:])[:32]
	corpusMu.Lock()
	defer corpusMu.Unlock()
	dir := corpusDir(format)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	seedPath := filepath.Join(dir, name+".seed")
	if _, err := os.Stat(seedPath); err == nil {
		// Already known: bump mtime so a frequently-rediscovered (still-valuable) crasher is treated as
		// recently-used and is not the one evicted — turns insertion-order LRU into use-based LRU.
		now := time.Now()
		_ = os.Chtimes(seedPath, now, now)
		return false, nil
	}
	if err := os.WriteFile(seedPath, input, 0o644); err != nil {
		return false, err
	}
	if note != "" {
		_ = os.WriteFile(filepath.Join(dir, name+".note"), []byte(note), 0o644)
	}
	evictOldest(dir, corpusCapPerFormat)
	return true, nil
}

// LoadSeeds returns every promoted crasher input for a format (newest first).
func LoadSeeds(format string) [][]byte {
	corpusMu.Lock()
	defer corpusMu.Unlock()
	var out [][]byte
	for _, p := range seedPaths(corpusDir(format)) {
		if data, err := os.ReadFile(p); err == nil {
			out = append(out, data)
		}
	}
	return out
}

// CorpusStats returns the number of promoted crashers for a format.
func CorpusStats(format string) int {
	corpusMu.Lock()
	defer corpusMu.Unlock()
	return len(seedPaths(corpusDir(format)))
}

func seedPaths(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type fe struct {
		path string
		mod  int64
	}
	var fes []fe
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".seed") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		fes = append(fes, fe{filepath.Join(dir, e.Name()), info.ModTime().UnixNano()})
	}
	sort.Slice(fes, func(i, j int) bool { return fes[i].mod > fes[j].mod }) // newest first
	out := make([]string, 0, len(fes))
	for _, f := range fes {
		out = append(out, f.path)
	}
	return out
}

func evictOldest(dir string, limit int) {
	paths := seedPaths(dir) // newest first
	if len(paths) <= limit {
		return
	}
	for _, p := range paths[limit:] { // oldest beyond the cap
		_ = os.Remove(p)
		_ = os.Remove(strings.TrimSuffix(p, ".seed") + ".note")
	}
}

// CorpusSummary is a compact prompt digest of corpus depth per format.
func CorpusSummary() string {
	corpusMu.Lock()
	defer corpusMu.Unlock()
	ents, err := os.ReadDir(dataPath("corpus"))
	if err != nil || len(ents) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("EVOLVING CRASHER CORPUS — promoted known-interesting inputs per format (mutate from these, not just the base seed):\n")
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if n := len(seedPaths(filepath.Join(dataPath("corpus"), e.Name()))); n > 0 {
			b.WriteString(fmt.Sprintf("- %s: %d crashers\n", e.Name(), n))
		}
	}
	return b.String()
}
