package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RegressionRun records one attempt to re-run a stored PoC against a specific
// build. It is separate from patch_sufficiency.jsonl, which records the typed
// fix-verdict gate; this ledger is the raw audit trail.
type RegressionRun struct {
	Unix     int64  `json:"unix"`
	Lead     string `json:"lead"`
	Build    string `json:"build"`
	Provider string `json:"provider,omitempty"`
	Status   string `json:"status"` // no-fire | fired | infra-failure
	Evidence string `json:"evidence,omitempty"`
}

var regressionMu sync.Mutex

const regressionRunsFileName = "regression_runs.jsonl"

func regressionRunsPath() string { return dataPath(regressionRunsFileName) }

// RecordRegressionRun appends one raw regression-run row.
func RecordRegressionRun(r RegressionRun) (RegressionRun, error) {
	r.Lead = strings.TrimSpace(r.Lead)
	r.Build = strings.TrimSpace(r.Build)
	if r.Lead == "" {
		return RegressionRun{}, fmt.Errorf("regression run requires -lead")
	}
	if r.Build == "" {
		return RegressionRun{}, fmt.Errorf("regression run requires -build")
	}
	switch strings.ToLower(strings.TrimSpace(r.Status)) {
	case "no-fire", "fired", "infra-failure":
		r.Status = strings.ToLower(strings.TrimSpace(r.Status))
	default:
		return RegressionRun{}, fmt.Errorf("regression run status must be no-fire|fired|infra-failure")
	}
	if r.Unix <= 0 {
		r.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return RegressionRun{}, err
	}
	line = append(line, '\n')
	regressionMu.Lock()
	defer regressionMu.Unlock()
	if err := appendLineLocked(regressionRunsPath(), line); err != nil {
		return RegressionRun{}, err
	}
	return r, nil
}

// RegressionRunsForLead returns all regression runs for a lead, newest first.
func RegressionRunsForLead(lead string) []RegressionRun {
	lead = strings.TrimSpace(lead)
	regressionMu.Lock()
	defer regressionMu.Unlock()
	var out []RegressionRun
	for _, r := range readRegressionRunsUnlocked() {
		if lead == "" || strings.EqualFold(strings.TrimSpace(r.Lead), lead) {
			out = append(out, r)
		}
	}
	return out
}

func readRegressionRunsUnlocked() []RegressionRun {
	f, err := os.Open(regressionRunsPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []RegressionRun
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r RegressionRun
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// RegressionCandidate is a lead whose stored PoC should be re-run against a new
// Apple build to verify whether a patch is sufficient.
type RegressionCandidate struct {
	Lead        string
	Surface     string
	Ticket      string
	CVE         string
	LastBuild   string
	TargetBuild string
	PocPath     string
	Trigger     string
	Reason      string // submitted-dup | cve-lead | patched-dup-pending
}

var cveInLeadKeyRe = regexp.MustCompile(`(?i)cve-\d{4}-\d{3,}`)

// RegressionCandidates enumerates leads that need a patch-sufficiency re-run on
// the target build. It uses submitted-surface overlaps and CVE-id leads as the
// primary sources; other retired-as-patched leads are caught by the
// patch-sufficiency gate at submission time.
func RegressionCandidates(targetBuild string) []RegressionCandidate {
	targetBuild = strings.TrimSpace(targetBuild)
	if targetBuild == "" {
		targetBuild = CurrentHostBuild()
	}
	seen := make(map[string]bool)
	var out []RegressionCandidate

	// Source 1: open escalations that overlap a submitted surface (exact sent-dups
	// and coarse component rot). These are the highest-confidence candidates.
	for _, row := range OpenEscalationSubmittedSurfaceOverlap(targetBuild) {
		if row.PatchSufficiencyVerified {
			continue
		}
		lead := strings.TrimSpace(row.LeadKey)
		if lead == "" || seen[lead] {
			continue
		}
		seen[lead] = true
		out = append(out, RegressionCandidate{
			Lead:        lead,
			Surface:     row.Surface,
			Ticket:      strings.TrimSpace(row.Ticket),
			TargetBuild: targetBuild,
			PocPath:     guessPocPath(lead),
			Trigger:     guessTriggerPath(lead),
			Reason:      "submitted-dup",
		})
	}

	// Source 2: open escalations whose lead key carries a CVE id and lack a
	// sufficient current-build patch-sufficiency row.
	for _, e := range readEscalations() {
		if e.Status != StatusOpen {
			continue
		}
		lead := strings.TrimSpace(e.LeadKey)
		if lead == "" || seen[lead] {
			continue
		}
		if !cveInLeadKeyRe.MatchString(lead) {
			continue
		}
		if ok, _ := PatchSufficiencyVerified(lead, targetBuild); ok {
			continue
		}
		cve := extractCVE(lead)
		seen[lead] = true
		out = append(out, RegressionCandidate{
			Lead:        lead,
			Surface:     e.Surface,
			CVE:         cve,
			LastBuild:   strings.TrimSpace(e.Build),
			TargetBuild: targetBuild,
			PocPath:     guessPocPath(lead),
			Trigger:     guessTriggerPath(lead),
			Reason:      "cve-lead",
		})
	}

	return out
}

func extractCVE(lead string) string {
	m := cveInLeadKeyRe.FindString(lead)
	return strings.ToUpper(m)
}

// guessPocPath returns a heuristic path to the lead's PoC source. Callers should
// verify existence before relying on it.
func guessPocPath(lead string) string {
	clean := strings.ReplaceAll(lead, ":", "_")
	candidates := []string{
		filepath.Join("apple", clean, "PoC"),
		filepath.Join("apple", clean, "poc"),
		filepath.Join("work", "leads", clean, "PoC"),
		filepath.Join("work", "leads", clean, "poc"),
		filepath.Join("work", "leads", clean, "poc.swift"),
	}
	return candidates[0]
}

// guessTriggerPath returns a heuristic path to the lead's trigger script. Callers
// should verify existence before relying on it.
func guessTriggerPath(lead string) string {
	clean := strings.ReplaceAll(lead, ":", "_")
	candidates := []string{
		filepath.Join("apple", clean, "trigger.sh"),
		filepath.Join("work", "leads", clean, "trigger.sh"),
	}
	return candidates[0]
}
