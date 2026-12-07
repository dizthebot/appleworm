package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// symbol_census.go records, as typed rows, the disassembled verdict of a gate
// symbol across GPU families / OS builds / devices — the census that turned the
// IOGPU DropMDSID lead into a build-bounded NEG (isHWDSIDAvailable == const-false
// on M2/M3/M4/M5 + iPadOS). Its job is the RE-OPEN TRIGGER: a dead-code lead gated
// by such a symbol stays NEG only while every census row reads const-false; the
// moment any build/device disassembles the symbol as non-const (a real capability
// read or const-true), the feature may be enabled there and the lead must re-open.
// Keyed off the typed Verdict enum, never prose.

const symbolCensusFileName = "symbol_census.jsonl"

// Verdicts. const-false = `mov w0,#0; ret` (feature compiled off). const-true =
// `mov w0,#1; ret`. non-const = reads memory/register or branches (feature may be
// live). absent = symbol not found in the image. unchecked = not yet disassembled.
const (
	SymbolVerdictConstFalse = "const-false"
	SymbolVerdictConstTrue  = "const-true"
	SymbolVerdictNonConst   = "non-const"
	SymbolVerdictAbsent     = "absent"
	SymbolVerdictUnchecked  = "unchecked"
)

// SymbolCensusRecord is one (symbol, build, device, gpu_family) disassembly verdict.
type SymbolCensusRecord struct {
	Unix      int64  `json:"unix"`
	Symbol    string `json:"symbol"`
	Build     string `json:"build"`
	Device    string `json:"device,omitempty"`
	GPUFamily string `json:"gpu_family,omitempty"`
	Kext      string `json:"kext,omitempty"`
	Verdict   string `json:"verdict"`
	Disasm    string `json:"disasm,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
	Lead      string `json:"lead,omitempty"` // the dead-code lead this census gates, if any
}

func symbolCensusPath() string { return dataPath(symbolCensusFileName) }

func validSymbolVerdict(v string) bool {
	switch v {
	case SymbolVerdictConstFalse, SymbolVerdictConstTrue, SymbolVerdictNonConst, SymbolVerdictAbsent, SymbolVerdictUnchecked:
		return true
	default:
		return false
	}
}

// RecordSymbolCensus appends a typed census row. Symbol, build and a valid verdict
// are required; a census with no build anchor cannot gate a re-open decision.
func RecordSymbolCensus(rec SymbolCensusRecord) (SymbolCensusRecord, error) {
	rec.Symbol = strings.TrimSpace(rec.Symbol)
	rec.Build = strings.TrimSpace(rec.Build)
	rec.Verdict = strings.ToLower(strings.TrimSpace(rec.Verdict))
	if rec.Symbol == "" {
		return SymbolCensusRecord{}, fmt.Errorf("symbol-census: -symbol required")
	}
	if rec.Build == "" {
		return SymbolCensusRecord{}, fmt.Errorf("symbol-census: -build required")
	}
	if !validSymbolVerdict(rec.Verdict) {
		return SymbolCensusRecord{}, fmt.Errorf("symbol-census: -verdict must be const-false|const-true|non-const|absent|unchecked")
	}
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return SymbolCensusRecord{}, err
	}
	line = append(line, '\n')
	if err := appendLineLocked(symbolCensusPath(), line); err != nil {
		return SymbolCensusRecord{}, err
	}
	return rec, nil
}

// ReadSymbolCensus returns all rows (oldest first).
func ReadSymbolCensus() []SymbolCensusRecord {
	f, err := os.Open(symbolCensusPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []SymbolCensusRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r SymbolCensusRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// SymbolEnabledAnywhere is the re-open trigger: it reports whether any recorded
// census row for the symbol reads as potentially-live (const-true or non-const).
// A dead-code lead gated by this symbol must re-open when this flips true.
func SymbolEnabledAnywhere(symbol string) (bool, []SymbolCensusRecord) {
	symbol = strings.TrimSpace(symbol)
	var live []SymbolCensusRecord
	for _, r := range ReadSymbolCensus() {
		if !strings.EqualFold(strings.TrimSpace(r.Symbol), symbol) {
			continue
		}
		if r.Verdict == SymbolVerdictConstTrue || r.Verdict == SymbolVerdictNonConst {
			live = append(live, r)
		}
	}
	return len(live) > 0, live
}

// SymbolCensusCoverage summarizes the verdict spread for a symbol so a build bump
// can tell whether the census needs a re-probe (no row for the current build).
func SymbolCensusCoverage(symbol, currentBuild string) (covered bool, verdictsByBuild map[string]string) {
	symbol = strings.TrimSpace(symbol)
	currentBuild = strings.TrimSpace(currentBuild)
	verdictsByBuild = map[string]string{}
	for _, r := range ReadSymbolCensus() {
		if !strings.EqualFold(strings.TrimSpace(r.Symbol), symbol) {
			continue
		}
		verdictsByBuild[r.Build] = r.Verdict
	}
	_, covered = verdictsByBuild[currentBuild]
	return covered, verdictsByBuild
}

// SymbolCensusReopenSymbols returns the census symbols that read non-const-false
// on any recorded target; each is a fired dead-code re-open trigger. Used by the
// self-audit so a build/device enabling a gated feature surfaces automatically.
func SymbolCensusReopenSymbols() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range ReadSymbolCensus() {
		if r.Verdict == SymbolVerdictConstTrue || r.Verdict == SymbolVerdictNonConst {
			s := strings.TrimSpace(r.Symbol)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

// SortedSymbolCensus returns rows for a symbol sorted by build+device for display.
func SortedSymbolCensus(symbol string) []SymbolCensusRecord {
	symbol = strings.TrimSpace(symbol)
	var out []SymbolCensusRecord
	for _, r := range ReadSymbolCensus() {
		if symbol == "" || strings.EqualFold(strings.TrimSpace(r.Symbol), symbol) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Build != out[j].Build {
			return out[i].Build < out[j].Build
		}
		return out[i].Device < out[j].Device
	})
	return out
}
