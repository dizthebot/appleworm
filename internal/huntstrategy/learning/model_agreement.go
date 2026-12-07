package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ModelAgreementRecord records that one or more agent backends reached the same
// verdict on a lead. It is used to gate expensive runtime work for high-priority
// leads: a single backend's assessment is not enough when the stakes are high.
type ModelAgreementRecord struct {
	Unix        int64    `json:"unix"`
	Lead        string   `json:"lead"`
	Surface     string   `json:"surface,omitempty"`
	Build       string   `json:"build,omitempty"`
	Backends    []string `json:"backends"`
	Verdict     string   `json:"verdict"` // agree-admit | agree-hold | disagree
	AgreedCount int      `json:"agreed_count"`
}

var modelAgreementMu sync.Mutex

const modelAgreementFileName = "model_agreement.jsonl"

func modelAgreementPath() string { return dataPath(modelAgreementFileName) }

// NormalizeModelBackend canonicalizes backend names for the model-agreement ledger.
func NormalizeModelBackend(b string) string {
	switch strings.ToLower(strings.TrimSpace(b)) {
	case "claude", "claude-code":
		return "claude"
	case "codex", "codex-cli":
		return "codex"
	case "k3", "kimi", "kimi-k3":
		return "k3"
	case "venice", "venice-ai", "deepseek-v4-1-flash-uncensored", "gemma-4-uncensored", "qwen-3-8-27b", "venice-uncensored", "venice-uncensored-1-2":
		return "venice"
	case "mlx", "mlx-local":
		return "mlx"
	case "human", "operator":
		return "human"
	default:
		return ""
	}
}

// NormalizeModelAgreementVerdict canonicalizes the model-agreement vocabulary.
func NormalizeModelAgreementVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(v, "_", "-"))) {
	case "agree-admit", "admit", "agree":
		return "agree-admit"
	case "agree-hold", "hold":
		return "agree-hold"
	case "disagree":
		return "disagree"
	default:
		return ""
	}
}

// ModelAgreementSatisfied reports whether at least two distinct backends have
// recorded an agree-admit verdict for this lead/build.
func ModelAgreementSatisfied(lead, build string) bool {
	lead = strings.TrimSpace(lead)
	build = strings.TrimSpace(build)
	if lead == "" {
		return false
	}
	modelAgreementMu.Lock()
	defer modelAgreementMu.Unlock()
	for _, r := range readModelAgreementUnlocked() {
		if !strings.EqualFold(strings.TrimSpace(r.Lead), lead) {
			continue
		}
		if build != "" && !strings.EqualFold(strings.TrimSpace(r.Build), build) {
			continue
		}
		if r.Verdict == "agree-admit" && r.AgreedCount >= 2 {
			return true
		}
	}
	return false
}

// RecordModelAgreement appends a model-agreement record. It normalizes backend
// names, deduplicates them, and computes the agreed count.
func RecordModelAgreement(rec ModelAgreementRecord) (ModelAgreementRecord, error) {
	rec.Lead = strings.TrimSpace(rec.Lead)
	rec.Build = strings.TrimSpace(rec.Build)
	rec.Verdict = NormalizeModelAgreementVerdict(rec.Verdict)
	if rec.Lead == "" {
		return ModelAgreementRecord{}, fmt.Errorf("model-agreement: -lead required")
	}
	if rec.Verdict == "" {
		return ModelAgreementRecord{}, fmt.Errorf("model-agreement: -verdict must be agree-admit|agree-hold|disagree")
	}
	seen := make(map[string]bool)
	var backends []string
	for _, b := range rec.Backends {
		b = NormalizeModelBackend(b)
		if b == "" || seen[b] {
			continue
		}
		seen[b] = true
		backends = append(backends, b)
	}
	sort.Strings(backends)
	rec.Backends = backends
	rec.AgreedCount = len(backends)
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return ModelAgreementRecord{}, err
	}
	line = append(line, '\n')
	modelAgreementMu.Lock()
	defer modelAgreementMu.Unlock()
	if err := appendLineLocked(modelAgreementPath(), line); err != nil {
		return ModelAgreementRecord{}, err
	}
	return rec, nil
}

// ModelAgreementsForLead returns all agreement records for a lead, newest first.
func ModelAgreementsForLead(lead string) []ModelAgreementRecord {
	lead = strings.TrimSpace(lead)
	modelAgreementMu.Lock()
	defer modelAgreementMu.Unlock()
	var out []ModelAgreementRecord
	for _, r := range readModelAgreementUnlocked() {
		if lead == "" || strings.EqualFold(strings.TrimSpace(r.Lead), lead) {
			out = append(out, r)
		}
	}
	return out
}

// AllModelAgreements returns every recorded model-agreement row, newest first.
func AllModelAgreements() []ModelAgreementRecord {
	return ModelAgreementsForLead("")
}

func readModelAgreementUnlocked() []ModelAgreementRecord {
	f, err := os.Open(modelAgreementPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []ModelAgreementRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r ModelAgreementRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}
