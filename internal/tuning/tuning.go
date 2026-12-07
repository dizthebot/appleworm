// Package tuning is the hot-reloadable self-tune store. The self-improvement loop
// writes it; activities + launchers read it live (no recompile). It holds the
// things that changed often during manual operation — prompt appends, the
// dead-lead/dead-surface lists, extra variant focus areas, and numeric thresholds.
//
// Determinism note: only ACTIVITIES and plain-Go LAUNCHERS may call Load(). Never
// call it from workflow code (file reads are non-deterministic and break Temporal
// replay). Workflows receive tuned values via activity results / launcher-built config.
package tuning

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Path is where the store lives (relative to the daemon cwd = research repo).
var Path = "data/self-tune/tuning.json"

// VariantArea mirrors types.VariantSeedInput without importing types (avoids an
// import cycle; the launcher converts).
type VariantArea struct {
	Area       string `json:"area"`
	BinaryHint string `json:"binary_hint"`
	MaxLeads   int    `json:"max_leads"`
}

// Tuning is the on-disk self-tune state. All fields optional; zero value = use
// compiled defaults everywhere.
type Tuning struct {
	// PromptAppends are extra instructions appended to a named prompt
	// (keys: "synth", "critique", "locate", "variant"). The loop adds a clause
	// here when it diagnoses an agent-behaviour failure (e.g. the read-only
	// no-refuse clause) instead of editing Go.
	PromptAppends map[string]string `json:"prompt_appends,omitempty"`
	// DeadLeads are lead IDs proven dead/unreachable — never (re)launch them.
	DeadLeads []string `json:"dead_leads,omitempty"`
	// DeadSurfaces are substrings of a lead title/target that mark a dead surface.
	DeadSurfaces []string `json:"dead_surfaces,omitempty"`
	// ExtraVariantAreas are additional focus areas for the variant seeder.
	ExtraVariantAreas []VariantArea `json:"extra_variant_areas,omitempty"`
	// Thresholds are named numeric overrides (e.g. "loop_chunk", concurrency knobs).
	Thresholds map[string]float64 `json:"thresholds,omitempty"`
	// DisabledWorkflows are workflow names main.go must NOT launch (e.g. the
	// low-value matrix recon). Hot-reloadable so the loop can disable a wasteful
	// workflow as DATA without editing the forbidden launch code.
	DisabledWorkflows []string `json:"disabled_workflows,omitempty"`
	// Notes is a human/loop-readable log of why the last change was made.
	Notes string `json:"notes,omitempty"`
}

var (
	mu     sync.RWMutex
	cached *Tuning
	cachedAt time.Time
	cachedMod time.Time
)

// Load returns the current tuning, re-reading the file when it changes. Safe to
// call frequently (cached, mtime-gated). Missing/invalid file => empty tuning.
func Load() Tuning {
	mu.RLock()
	c := cached
	mu.RUnlock()

	fi, statErr := os.Stat(Path)
	if statErr != nil {
		if c != nil {
			return *c
		}
		return Tuning{}
	}
	mod := fi.ModTime()
	if c != nil {
		mu.RLock()
		fresh := mod.Equal(cachedMod)
		mu.RUnlock()
		if fresh {
			return *c
		}
	}

	data, err := os.ReadFile(Path)
	if err != nil {
		if c != nil {
			return *c
		}
		return Tuning{}
	}
	var t Tuning
	if err := json.Unmarshal(data, &t); err != nil {
		// keep the last good value on a malformed write
		if c != nil {
			return *c
		}
		return Tuning{}
	}
	mu.Lock()
	cached = &t
	cachedMod = mod
	cachedAt = time.Now()
	mu.Unlock()
	return t
}

// PromptAppend returns the extra clause for a named prompt (empty if none).
func PromptAppend(key string) string {
	return Load().PromptAppends[key]
}

// IsDead reports whether a lead id or its title/target matches the dead lists.
func IsDead(id, title, target string) bool {
	t := Load()
	for _, d := range t.DeadLeads {
		if d != "" && d == id {
			return true
		}
	}
	for _, s := range t.DeadSurfaces {
		if s == "" {
			continue
		}
		if containsFold(title, s) || containsFold(target, s) || containsFold(id, s) {
			return true
		}
	}
	return false
}

// IsWorkflowDisabled reports whether a workflow name is on the hot-reload
// disabled list (main.go checks this before launching).
func IsWorkflowDisabled(name string) bool {
	for _, d := range Load().DisabledWorkflows {
		if d == name {
			return true
		}
	}
	return false
}

// Threshold returns a numeric override or the supplied default.
func Threshold(key string, def float64) float64 {
	if v, ok := Load().Thresholds[key]; ok {
		return v
	}
	return def
}

// Save writes the tuning store atomically (temp + rename) and invalidates cache.
func Save(t Tuning) error {
	if err := os.MkdirAll(dir(Path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	tmp := Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, Path); err != nil {
		return err
	}
	mu.Lock()
	cached = nil // force reload next Load()
	mu.Unlock()
	return nil
}

func dir(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}

func containsFold(s, sub string) bool {
	s, sub = toLower(s), toLower(sub)
	return len(sub) > 0 && indexOf(s, sub) >= 0
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func indexOf(s, sub string) int {
	if len(sub) == 0 {
		return 0
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
