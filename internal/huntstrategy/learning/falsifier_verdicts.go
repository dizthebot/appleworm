package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// FalsifierVerdict records the result of an adversarial disproof pass on a lead
// that has not yet produced a Gate-0 artifact. It is intentionally separate from
// the killed-fp ledger: a falsifier verdict is a pre-verification filter, while
// killed-fp records a fully investigated and disproved lead.
type FalsifierVerdict struct {
	Unix       int64    `json:"unix"`
	Lead       string   `json:"lead"`
	Surface    string   `json:"surface,omitempty"`
	Build      string   `json:"build,omitempty"`
	Verdict    string   `json:"verdict"` // admit-verification | disproved-guard | disproved-unreachable | disproved-self-boundary | disproved-by-design | disproved-missing-capability | hold-insufficient-evidence
	Reason     string   `json:"reason,omitempty"`
	Backends   []string `json:"backends,omitempty"`
	Provenance string   `json:"provenance,omitempty"`
}

var falsifierMu sync.Mutex

const falsifierVerdictsFileName = "falsifier_verdicts.jsonl"

func falsifierVerdictsPath() string { return dataPath(falsifierVerdictsFileName) }

// NormalizeFalsifierVerdict canonicalizes the falsifier verdict vocabulary.
func NormalizeFalsifierVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(v, "_", "-"))) {
	case "admit-verification", "admit":
		return "admit-verification"
	case "disproved-guard", "guard":
		return "disproved-guard"
	case "disproved-unreachable", "unreachable":
		return "disproved-unreachable"
	case "disproved-self-boundary", "self-boundary":
		return "disproved-self-boundary"
	case "disproved-by-design", "by-design":
		return "disproved-by-design"
	case "disproved-missing-capability", "missing-capability":
		return "disproved-missing-capability"
	case "hold-insufficient-evidence", "hold", "insufficient-evidence":
		return "hold-insufficient-evidence"
	default:
		return ""
	}
}

// FalsifierVerdictAdmits reports whether the lead has a recent admit-verification
// verdict on the given build. A disproved verdict never admits; a hold verdict is
// not admission.
func FalsifierVerdictAdmits(lead, build string) bool {
	v, ok := falsifierVerdictState(lead, build)
	return ok && v == "admit-verification"
}

// FalsifierVerdictDisproves reports whether the ledger contains a typed disproof
// for this lead/build. It is used to skip already-disproved leads before they
// burn runtime time.
func FalsifierVerdictDisproves(lead, build string) bool {
	v, ok := falsifierVerdictState(lead, build)
	if !ok {
		return false
	}
	return v != "admit-verification" && v != "hold-insufficient-evidence"
}

// falsifierVerdictState returns the most recent verdict for a lead/build and
// whether any verdict was found.
func falsifierVerdictState(lead, build string) (string, bool) {
	lead = strings.TrimSpace(lead)
	build = strings.TrimSpace(build)
	if lead == "" {
		return "", false
	}
	falsifierMu.Lock()
	defer falsifierMu.Unlock()
	var best FalsifierVerdict
	found := false
	for _, v := range readFalsifierVerdictsUnlocked() {
		if !strings.EqualFold(strings.TrimSpace(v.Lead), lead) {
			continue
		}
		if build != "" && !strings.EqualFold(strings.TrimSpace(v.Build), build) {
			continue
		}
		if !found || v.Unix >= best.Unix {
			best = v
			found = true
		}
	}
	if !found {
		return "", false
	}
	return best.Verdict, true
}

// RecordFalsifierVerdict appends a typed falsifier verdict. The lead and verdict
// are required; build should be supplied when available so the verdict does not
// incorrectly admit across builds.
func RecordFalsifierVerdict(v FalsifierVerdict) (FalsifierVerdict, error) {
	v.Lead = strings.TrimSpace(v.Lead)
	v.Build = strings.TrimSpace(v.Build)
	v.Verdict = NormalizeFalsifierVerdict(v.Verdict)
	if v.Lead == "" {
		return FalsifierVerdict{}, fmt.Errorf("falsifier verdict requires -lead")
	}
	if v.Verdict == "" {
		return FalsifierVerdict{}, fmt.Errorf("falsifier verdict must be one of admit-verification|disproved-guard|disproved-unreachable|disproved-self-boundary|disproved-by-design|disproved-missing-capability|hold-insufficient-evidence")
	}
	if v.Unix <= 0 {
		v.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(v)
	if err != nil {
		return FalsifierVerdict{}, err
	}
	line = append(line, '\n')
	falsifierMu.Lock()
	defer falsifierMu.Unlock()
	if err := appendLineLocked(falsifierVerdictsPath(), line); err != nil {
		return FalsifierVerdict{}, err
	}
	return v, nil
}

// FalsifierVerdictsForLead returns all verdicts for a lead, newest first.
func FalsifierVerdictsForLead(lead string) []FalsifierVerdict {
	lead = strings.TrimSpace(lead)
	falsifierMu.Lock()
	defer falsifierMu.Unlock()
	var out []FalsifierVerdict
	for _, v := range readFalsifierVerdictsUnlocked() {
		if lead == "" || strings.EqualFold(strings.TrimSpace(v.Lead), lead) {
			out = append(out, v)
		}
	}
	return out
}

// AllFalsifierVerdicts returns every recorded falsifier verdict, newest first.
func AllFalsifierVerdicts() []FalsifierVerdict {
	return FalsifierVerdictsForLead("")
}

func readFalsifierVerdictsUnlocked() []FalsifierVerdict {
	f, err := os.Open(falsifierVerdictsPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []FalsifierVerdict
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var v FalsifierVerdict
		if json.Unmarshal([]byte(line), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}
