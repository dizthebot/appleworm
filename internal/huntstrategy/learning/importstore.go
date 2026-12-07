package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// ImportStats reports what a cross-machine knowledge merge added.
type ImportStats struct {
	NewHeuristics int `json:"new_heuristics"`
	NewCrashers   int `json:"new_crashers"`
	SuppressAdded int `json:"suppress_added"`
}

// ImportFrom merges the PORTABLE hunt knowledge of another appleworm-mem store (fromDir, a
// data/learning directory) into the local store: validated/learned heuristics
// (knowledge.json), the crasher corpus (SHA-deduped), and the already-submitted suppress
// list. It deliberately does NOT merge host-specific bandit state (outcomes.jsonl,
// strategy.json) — those reflect one machine's run history and would skew the other
// host's arm statistics. Reuses the dedup-aware writers (RecordLearning / PromoteCrasher)
// so re-running is idempotent. This is how hunt knowledge moves between machines (e.g.
// rhyno -> the live M2): rsync the store dir over, then `appleworm-mem import -from <dir>`.
func ImportFrom(fromDir string) (ImportStats, error) {
	var st ImportStats

	// 1. Heuristics (knowledge.json) — re-record each into the local store (dedups by claim).
	if data, err := os.ReadFile(filepath.Join(fromDir, "knowledge.json")); err == nil {
		var m map[string]*KnowledgeNote
		if json.Unmarshal(data, &m) == nil {
			for _, n := range m {
				if n == nil || strings.TrimSpace(n.Claim) == "" {
					continue
				}
				if rec, _ := RecordLearning(n.Surface, n.Claim, n.Validated, n.Reward); rec {
					st.NewHeuristics++
				}
			}
		}
	}

	// 2. Crasher corpus — promote each seed into the local corpus (SHA-deduped per format).
	corpusRoot := filepath.Join(fromDir, "corpus")
	if formats, err := os.ReadDir(corpusRoot); err == nil {
		for _, f := range formats {
			if !f.IsDir() {
				continue
			}
			format := f.Name()
			fdir := filepath.Join(corpusRoot, format)
			seeds, _ := os.ReadDir(fdir)
			for _, s := range seeds {
				if s.IsDir() || !strings.HasSuffix(s.Name(), ".seed") {
					continue
				}
				b, err := os.ReadFile(filepath.Join(fdir, s.Name()))
				if err != nil || len(b) == 0 {
					continue
				}
				if ok, _ := PromoteCrasher(format, b, "imported from "+filepath.Base(fromDir)); ok {
					st.NewCrashers++
				}
			}
		}
	}

	// 3. Suppress ledger (already-submitted / dead leads) — union by token.
	if data, err := os.ReadFile(filepath.Join(fromDir, "suppress.json")); err == nil {
		var ledger StandingProtectionLedger
		if json.Unmarshal(data, &ledger) == nil {
			st.SuppressAdded = mergeSuppress(ledger.Entries)
		}
	}

	return st, nil
}

func mergeSuppress(incoming []StandingProtectionEntry) int {
	path := dataPath("suppress.json")
	added := 0
	_ = withStoreFileLock(path+".lock", func() error {
		seen := map[string]bool{}
		ledger := StandingProtectionLedger{Version: 1, Kind: "suppress", Entries: []StandingProtectionEntry{}}
		if cur, err := os.ReadFile(path); err == nil {
			var existing StandingProtectionLedger
			if json.Unmarshal(cur, &existing) == nil {
				if existing.Version != 0 {
					ledger.Version = existing.Version
				}
				if strings.TrimSpace(existing.Kind) != "" {
					ledger.Kind = existing.Kind
				}
				for _, entry := range existing.Entries {
					if t := strings.TrimSpace(entry.Token); t != "" {
						seen[strings.ToLower(t)] = true
						ledger.Entries = append(ledger.Entries, entry)
					}
				}
			}
		}
		for _, entry := range incoming {
			t := strings.TrimSpace(entry.Token)
			if t == "" || seen[strings.ToLower(t)] {
				continue
			}
			seen[strings.ToLower(t)] = true
			entry.Token = t
			ledger.Entries = append(ledger.Entries, entry)
			added++
		}
		if added > 0 {
			raw, err := json.MarshalIndent(ledger, "", "  ")
			if err != nil {
				return err
			}
			return atomicWriteFile(path, append(raw, '\n'), 0o644)
		}
		return nil
	})
	return added
}
