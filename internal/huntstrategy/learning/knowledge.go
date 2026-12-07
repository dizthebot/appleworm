package learning

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// KnowledgeNote is a semantic, transferable hunting learning the agent WRITES from
// experience and READS next run — the "skill from experience" the old self-
// improvement loop never produced (it emitted the same 3 generic strings 179x).
//
// Two structural guards stop that pathology:
//  1. DEDUP — an identical claim is never stored twice; re-assertion bumps Seen.
//  2. OUTCOME-GATING — a note is Validated only when a real runtime outcome backed
//     it, so unproven hypotheses cannot masquerade as knowledge.
type KnowledgeNote struct {
	Surface   string  `json:"surface"`
	Claim     string  `json:"claim"` // the reusable heuristic, in the agent's words
	Validated bool    `json:"validated"`
	Seen      int     `json:"seen"`   // re-assertion count (the anti-stuck-record counter)
	Reward    float64 `json:"reward"` // best reward associated with this learning
	FirstUnix int64   `json:"first_unix"`
	LastUnix  int64   `json:"last_unix"`
}

const knowledgeCap = 500 // bound the store; evict lowest-value when over

var knowMu sync.Mutex

func knowledgeFile() string { return dataPath("knowledge.json") }

// normalizeClaim collapses a claim to a dedup key: lowercase, single-spaced, no
// surrounding punctuation. Identical ideas phrased the same map to one note.
func normalizeClaim(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, ".,;:!?-_ ")
	return strings.Join(strings.Fields(s), " ")
}

func noteKey(surface, claim string) string {
	return strings.ToLower(strings.TrimSpace(surface)) + "\x00" + normalizeClaim(claim)
}

// ErrNoteEvicted reports that a freshly added knowledge note was immediately
// evicted as the weakest entry in a full store, so it was NOT durably recorded.
// A caller that must know whether a note will survive (e.g. the `learn` CLI)
// checks for this instead of trusting the recorded-new boolean, which used to be
// true even when the note was dropped in the same call or the write failed.
var ErrNoteEvicted = errors.New("knowledge note evicted as the weakest entry in a full store; not durably recorded")

// RecordLearning stores (or reinforces) one semantic learning. It returns
// (recordedNew, err). recordedNew is true only when a NEW note was durably
// written; a repeat claim bumps Seen / ORs Validated / keeps the best reward and
// returns (false, nil). err is non-nil when the note could not be persisted:
// ErrNoteEvicted when it scored below the store cap and was evicted in the same
// call (an unvalidated, zero-reward note scores the global minimum and cannot
// survive on a busy host), or the underlying write error. validated=true means a
// real runtime outcome backed the claim.
func RecordLearning(surface, claim string, validated bool, reward float64) (bool, error) {
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return false, nil
	}
	knowMu.Lock()
	defer knowMu.Unlock()
	wroteNew := false
	if err := withStoreLock("knowledge", func() error {
		m := loadKnowledge()
		k := noteKey(surface, claim)
		now := time.Now().Unix()
		if e := m[k]; e != nil {
			e.Seen++
			e.Validated = e.Validated || validated
			if reward > e.Reward {
				e.Reward = reward
			}
			e.LastUnix = now
			return saveKnowledge(m)
		}
		m[k] = &KnowledgeNote{
			Surface: strings.TrimSpace(surface), Claim: claim, Validated: validated,
			Seen: 1, Reward: reward, FirstUnix: now, LastUnix: now,
		}
		evictWeakest(m, knowledgeCap)
		if _, kept := m[k]; !kept {
			// The note we just added was the weakest in a full store and was
			// dropped in the same call, so nothing new was persisted. Report the
			// truth instead of printing "recorded (new)" for a vanished note.
			return ErrNoteEvicted
		}
		if err := saveKnowledge(m); err != nil {
			return err
		}
		wroteNew = true
		return nil
	}); err != nil {
		return false, err
	}
	return wroteNew, nil
}

func loadKnowledge() map[string]*KnowledgeNote {
	m := map[string]*KnowledgeNote{}
	data, err := os.ReadFile(knowledgeFile())
	if err != nil {
		return m
	}
	_ = json.Unmarshal(data, &m)
	if m == nil {
		m = map[string]*KnowledgeNote{}
	}
	return m
}

func saveKnowledge(m map[string]*KnowledgeNote) error {
	if err := os.MkdirAll(filepath.Dir(knowledgeFile()), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(m) // compact: 300KB+ rewritten per learn; indentation is pure write-amp here
	if err != nil {
		return err
	}
	return atomicWriteFile(knowledgeFile(), data, 0o644)
}

// score ranks a note for retention/surfacing: validated + rewarding + reinforced.
func (n *KnowledgeNote) score() float64 {
	s := n.Reward + float64(n.Seen)*0.1
	if n.Validated {
		s += 10
	}
	return s
}

func evictWeakest(m map[string]*KnowledgeNote, limit int) {
	if len(m) <= limit {
		return
	}
	type kv struct {
		key string
		n   *KnowledgeNote
	}
	all := make([]kv, 0, len(m))
	for k, n := range m {
		all = append(all, kv{k, n})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].n.score() < all[j].n.score() })
	for _, e := range all[:len(m)-limit] {
		delete(m, e.key)
	}
}

// ValidatedLearnings returns outcome-backed notes for a surface, best first.
func ValidatedLearnings(surface string) []KnowledgeNote {
	knowMu.Lock()
	defer knowMu.Unlock()
	m := loadKnowledge()
	var out []KnowledgeNote
	for _, n := range m {
		if n.Validated && (surface == "" || n.Surface == surface) {
			out = append(out, *n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].score() > out[j].score() })
	return out
}

// KnowledgeSummary is the prompt block of learned hunting heuristics — validated
// (outcome-backed) first, then the strongest hypotheses. Empty if nothing learned.
func KnowledgeSummary() string {
	knowMu.Lock()
	defer knowMu.Unlock()
	m := loadKnowledge()
	if len(m) == 0 {
		return ""
	}
	notes := make([]KnowledgeNote, 0, len(m))
	for _, n := range m {
		notes = append(notes, *n)
	}
	sort.Slice(notes, func(i, j int) bool { return notes[i].score() > notes[j].score() })
	var b strings.Builder
	b.WriteString("LEARNED HUNTING KNOWLEDGE — top reusable heuristics (full set on disk). [V]=validated by a real runtime outcome; others are hypotheses. Apply these before re-deriving.\n")
	for i, n := range notes {
		if i >= knowledgeSummaryMax { // cap entry COUNT — recall is read every cycle x N workers (input cost)
			break
		}
		tag := " "
		if n.Validated {
			tag = "V"
		}
		surf := n.Surface
		if surf == "" {
			surf = "general"
		}
		b.WriteString(fmt.Sprintf("- [%s] (%s) %s\n", tag, surf, truncateClaim(n.Claim, knowledgeClaimMax)))
	}
	return b.String()
}

// recall is read by every cycle across N parallel workers, so cap its size: a bounded number of the
// highest-scored heuristics, each claim truncated. The verbose entry survives in full in knowledge.json.
const (
	knowledgeSummaryMax = 24
	knowledgeClaimMax   = 300
)

func truncateClaim(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + " …[truncated]"
}
