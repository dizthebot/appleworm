package huntstrategy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// coverageFile is the daemon's persistent record of WHAT IT HAS ALREADY TRIED:
// per surface (a fuzz format, a lead id, a variant area) the attempt count, the
// outcome histogram, and whether anything crashed. This is the complement to the
// research corpus (what we already FOUND): corpus says "don't re-hunt these",
// coverage says "you already tried this surface N times with this result — a wall,
// or a gap worth more effort". The seeder + self-audit read it to pick GAPS.
const coverageFile = "data/self-tune/coverage.json"

// CoverageEntry is one surface's attempt history.
type CoverageEntry struct {
	Surface  string         `json:"surface"`
	Attempts int            `json:"attempts"`
	Outcomes map[string]int `json:"outcomes"` // parsed/rejected/crashed/infra_error/...
	Crashes  int            `json:"crashes"`
	LastUnix int64          `json:"last_unix"`
	LastNote string         `json:"last_note,omitempty"`
}

var covMu sync.Mutex

// RecordCoverage logs one attempt against a surface plus its outcome. Read-modify-
// write under a process mutex (the daemon is the only writer). Safe to call from
// activities; do not call from workflow code (it stamps wall-clock time).
func RecordCoverage(surface, outcome string, crashed bool, note string) {
	surface = strings.TrimSpace(surface)
	if surface == "" {
		return
	}
	covMu.Lock()
	defer covMu.Unlock()
	m := loadCoverage()
	e := m[surface]
	if e == nil {
		e = &CoverageEntry{Surface: surface, Outcomes: map[string]int{}}
		m[surface] = e
	}
	if e.Outcomes == nil {
		e.Outcomes = map[string]int{}
	}
	e.Attempts++
	if outcome != "" {
		e.Outcomes[outcome]++
	}
	if crashed {
		e.Crashes++
	}
	e.LastUnix = time.Now().Unix()
	if note != "" {
		e.LastNote = note
	}
	saveCoverage(m)
}

func loadCoverage() map[string]*CoverageEntry {
	m := map[string]*CoverageEntry{}
	data, err := os.ReadFile(coverageFile)
	if err != nil {
		return m
	}
	_ = json.Unmarshal(data, &m)
	if m == nil {
		m = map[string]*CoverageEntry{}
	}
	return m
}

func saveCoverage(m map[string]*CoverageEntry) {
	_ = os.MkdirAll(filepath.Dir(coverageFile), 0o755)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	tmp := coverageFile + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, coverageFile) // atomic swap
	}
}

// CoverageSummary is a compact prompt-injection digest of what's been tried,
// sorted by attempts, flagging WALLs (≥20 attempts, 0 crashes = the surface is
// resisting; pivot or change strategy) so the agent prefers untried GAPS.
func CoverageSummary() string {
	covMu.Lock()
	defer covMu.Unlock()
	m := loadCoverage()
	if len(m) == 0 {
		return ""
	}
	type row struct {
		s string
		e *CoverageEntry
	}
	rows := make([]row, 0, len(m))
	for s, e := range m {
		rows = append(rows, row{s, e})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].e.Attempts > rows[j].e.Attempts })

	var b strings.Builder
	b.WriteString("COVERAGE LEDGER — surfaces the daemon has ALREADY TRIED (attempts/crashes). A [WALL] is ≥20 attempts with 0 crashes: that surface is resisting crude effort — either change MUTATION STRATEGY (deeper structure-awareness, different field) or PIVOT to an untried surface. A surface NOT in this list is an untried GAP — prefer gaps and win-class siblings.\n")
	for i, r := range rows {
		if i >= 40 {
			b.WriteString(fmt.Sprintf("…(+%d more surfaces)\n", len(rows)-40))
			break
		}
		flag := ""
		if r.e.Attempts >= 20 && r.e.Crashes == 0 {
			flag = " [WALL]"
		} else if r.e.Crashes > 0 {
			flag = fmt.Sprintf(" [%d CRASH]", r.e.Crashes)
		}
		note := ""
		if r.e.LastNote != "" {
			note = " — " + r.e.LastNote
		}
		b.WriteString(fmt.Sprintf("- %s: %d attempts, %d crashes%s%s\n", r.s, r.e.Attempts, r.e.Crashes, flag, note))
	}
	return b.String()
}
