package learning

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// StaticLead is a disassembly/source-derived hypothesis. It is deliberately
// separate from Finding: this ledger can queue work, but it is never Gate-0
// proof and must not feed confirmed findings without a distinct runtime artifact.
type StaticLead struct {
	Unix                    int64    `json:"unix"`
	ID                      string   `json:"id"`
	Source                  string   `json:"source,omitempty"`
	SourceBuild             string   `json:"source_build,omitempty"`
	TargetBuild             string   `json:"target_build,omitempty"`
	ImagePath               string   `json:"image_path,omitempty"`
	ImageSHA256             string   `json:"image_sha256,omitempty"`
	Function                string   `json:"function,omitempty"`
	VAddr                   string   `json:"vaddr,omitempty"`
	RuleID                  string   `json:"rule_id,omitempty"`
	RuleVersion             string   `json:"rule_version,omitempty"`
	BacktestID              string   `json:"backtest_id,omitempty"`
	PatternKind             string   `json:"pattern_kind,omitempty"`
	TrustedField            string   `json:"trusted_field,omitempty"`
	TrustedFieldOffset      string   `json:"trusted_field_offset,omitempty"`
	MissingCheck            string   `json:"missing_check,omitempty"`
	Sink                    string   `json:"sink,omitempty"`
	CallerChain             []string `json:"caller_chain,omitempty"`
	BoundaryHypothesis      string   `json:"boundary_hypothesis,omitempty"`
	RequiredRuntimeArtifact string   `json:"required_runtime_artifact,omitempty"`
	DisasmArtifact          string   `json:"disasm_artifact,omitempty"`
	ProvenanceSHA256        string   `json:"provenance_sha256,omitempty"`
	WitnessFormat           string   `json:"witness_format,omitempty"`
	WitnessPath             string   `json:"witness_path,omitempty"`
	WitnessFieldLength      int      `json:"witness_field_length,omitempty"`
	WitnessFieldEndian      string   `json:"witness_field_endian,omitempty"`
	WitnessFieldHint        string   `json:"witness_field_hint,omitempty"`
	WitnessPreserveLead     int      `json:"witness_preserve_lead,omitempty"`
	Skill                   string   `json:"skill,omitempty"`
	RewardCeilingUSD        int      `json:"reward_ceiling_usd,omitempty"`
	Status                  string   `json:"status,omitempty"`
	Notes                   string   `json:"notes,omitempty"`
}

// DisasmFinding is the importer-facing name for a static analysis result. Keep
// it as an alias so disasm tools can emit either term without creating a second
// ledger or weakening the static-lead/Gate-0 split.
type DisasmFinding = StaticLead

var staticLeadMu sync.Mutex

// StaticLeadFile is the append-only static hypothesis ledger. Rows here are not
// confirmed artifacts and must not be treated as Apple submission evidence.
func StaticLeadFile() string { return dataPath("static_leads.jsonl") }

func ImportStaticLead(lead StaticLead) (StaticLead, error) {
	lead = normalizeStaticLead(lead)
	if err := ValidateStaticLead(lead); err != nil {
		return StaticLead{}, err
	}
	line, err := json.Marshal(lead)
	if err != nil {
		return StaticLead{}, err
	}
	staticLeadMu.Lock()
	defer staticLeadMu.Unlock()
	if err := appendLineLocked(StaticLeadFile(), append(line, '\n')); err != nil {
		return StaticLead{}, err
	}
	return lead, nil
}

// SupersedeStalePriorBuildLeads marks every open static lead carrying the given
// ruleID whose TargetBuild differs from currentBuild as superseded. A static
// lead ID is build-scoped, so a fresh full re-enumeration on a new build would
// otherwise orphan the entire prior build's census as permanently-open rows.
// Append-only + latest-per-ID read means re-appending the row with
// Status=superseded wins. Returns the number of leads superseded.
func SupersedeStalePriorBuildLeads(ruleID, currentBuild string) (int, error) {
	ruleID = strings.TrimSpace(ruleID)
	currentBuild = strings.TrimSpace(currentBuild)
	if ruleID == "" || currentBuild == "" {
		return 0, nil
	}
	n := 0
	for _, lead := range StaticLeads() {
		if lead.RuleID != ruleID {
			continue
		}
		if strings.ToLower(strings.TrimSpace(lead.Status)) != "open" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(lead.TargetBuild), currentBuild) {
			continue
		}
		lead.Status = "superseded"
		lead.Unix = time.Now().Unix()
		note := strings.TrimRight(strings.TrimSpace(lead.Notes), ";")
		if note != "" {
			note += "; "
		}
		lead.Notes = note + "superseded by " + ruleID + " census build=" + currentBuild
		if _, err := ImportStaticLead(lead); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func ValidateStaticLead(lead StaticLead) error {
	lead = normalizeStaticLead(lead)
	var missing []string
	if lead.ID == "" {
		missing = append(missing, "id")
	}
	if lead.Function == "" && lead.ImagePath == "" {
		missing = append(missing, "function_or_image_path")
	}
	if lead.PatternKind == "" {
		missing = append(missing, "pattern_kind")
	}
	if lead.RequiredRuntimeArtifact == "" {
		missing = append(missing, "required_runtime_artifact")
	}
	if lead.RuleID != "" && lead.BacktestID == "" {
		missing = append(missing, "backtest_id")
	}
	if len(missing) > 0 {
		return fmt.Errorf("static lead missing required field(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

func StaticLeads() []StaticLead {
	staticLeadMu.Lock()
	defer staticLeadMu.Unlock()
	rows := readStaticLeadsUnlocked()
	latest := make(map[string]StaticLead, len(rows))
	for _, row := range rows {
		row = normalizeStaticLead(row)
		if row.ID == "" {
			continue
		}
		latest[row.ID] = row
	}
	out := make([]StaticLead, 0, len(latest))
	for _, row := range latest {
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Unix != out[j].Unix {
			return out[i].Unix > out[j].Unix
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func StaticLeadByID(id string) (StaticLead, bool) {
	id = canonicalStaticLeadID(id)
	if id == "" {
		return StaticLead{}, false
	}
	for _, lead := range StaticLeads() {
		if lead.ID == id {
			return lead, true
		}
	}
	return StaticLead{}, false
}

func StaticLeadTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "walled", "wall", "dead", "rejected", "submitted", "suppressed", "duplicate", "known-neg", "audited-neg", "patched-public", "not-viable", "non-viable":
		return true
	default:
		return false
	}
}

func normalizeStaticLead(lead StaticLead) StaticLead {
	lead.Source = strings.TrimSpace(lead.Source)
	lead.SourceBuild = strings.TrimSpace(lead.SourceBuild)
	lead.TargetBuild = strings.TrimSpace(lead.TargetBuild)
	lead.ImagePath = strings.TrimSpace(lead.ImagePath)
	lead.ImageSHA256 = strings.ToLower(strings.TrimSpace(lead.ImageSHA256))
	lead.Function = strings.TrimSpace(lead.Function)
	lead.VAddr = strings.TrimSpace(lead.VAddr)
	lead.RuleID = strings.TrimSpace(lead.RuleID)
	lead.RuleVersion = strings.TrimSpace(lead.RuleVersion)
	lead.BacktestID = strings.TrimSpace(lead.BacktestID)
	lead.PatternKind = strings.TrimSpace(lead.PatternKind)
	lead.TrustedField = strings.TrimSpace(lead.TrustedField)
	lead.TrustedFieldOffset = strings.TrimSpace(lead.TrustedFieldOffset)
	lead.MissingCheck = strings.TrimSpace(lead.MissingCheck)
	lead.Sink = strings.TrimSpace(lead.Sink)
	lead.BoundaryHypothesis = strings.TrimSpace(lead.BoundaryHypothesis)
	lead.RequiredRuntimeArtifact = strings.TrimSpace(lead.RequiredRuntimeArtifact)
	lead.DisasmArtifact = strings.TrimSpace(lead.DisasmArtifact)
	lead.ProvenanceSHA256 = strings.ToLower(strings.TrimSpace(lead.ProvenanceSHA256))
	lead.WitnessFormat = strings.TrimSpace(lead.WitnessFormat)
	lead.WitnessPath = strings.TrimSpace(lead.WitnessPath)
	lead.WitnessFieldEndian = strings.TrimSpace(lead.WitnessFieldEndian)
	if lead.WitnessFieldEndian != "be" {
		lead.WitnessFieldEndian = "le"
	}
	lead.WitnessFieldHint = strings.TrimSpace(lead.WitnessFieldHint)
	if lead.WitnessFieldHint == "" && lead.TrustedFieldOffset != "" {
		lead.WitnessFieldHint = "count"
	}
	if lead.WitnessFieldLength == 0 && lead.TrustedFieldOffset != "" {
		lead.WitnessFieldLength = 4
	}
	if lead.WitnessPreserveLead < 0 {
		lead.WitnessPreserveLead = 0
	}
	lead.Skill = strings.TrimSpace(lead.Skill)
	lead.Status = strings.ToLower(strings.TrimSpace(lead.Status))
	lead.Notes = strings.TrimSpace(lead.Notes)
	lead.CallerChain = compactStaticLeadStrings(lead.CallerChain)
	if lead.Status == "" {
		lead.Status = "open"
	}
	if lead.Unix <= 0 {
		lead.Unix = time.Now().Unix()
	}
	lead.ID = canonicalStaticLeadID(lead.ID)
	if lead.ID == "" {
		lead.ID = generatedStaticLeadID(lead)
	}
	return lead
}

func compactStaticLeadStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func generatedStaticLeadID(lead StaticLead) string {
	name := firstNonEmptyLearning(lead.Function, lead.ImagePath, lead.RuleID, "static-lead")
	base := strings.ToLower(name)
	base = slugRe.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "static-lead"
	}
	if len(base) > 72 {
		base = strings.Trim(base[:72], "-")
	}
	h := sha256.New()
	for _, value := range []string{
		lead.Source,
		lead.SourceBuild,
		lead.TargetBuild,
		lead.ImagePath,
		lead.ImageSHA256,
		lead.Function,
		lead.VAddr,
		lead.RuleID,
		lead.RuleVersion,
		lead.BacktestID,
		lead.PatternKind,
		lead.TrustedField,
		lead.TrustedFieldOffset,
		lead.MissingCheck,
		lead.Sink,
		lead.BoundaryHypothesis,
	} {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(value))))
		_, _ = h.Write([]byte{0})
	}
	for _, caller := range lead.CallerChain {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(caller))))
		_, _ = h.Write([]byte{0})
	}
	return "static-lead:" + base + ":" + hex.EncodeToString(h.Sum(nil))[:12]
}

func canonicalStaticLeadID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return ""
	}
	id = strings.ReplaceAll(id, " ", "-")
	id = strings.Trim(id, "-")
	return id
}

func readStaticLeadsUnlocked() []StaticLead {
	f, err := os.Open(StaticLeadFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []StaticLead
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var lead StaticLead
		if json.Unmarshal([]byte(line), &lead) == nil {
			out = append(out, lead)
		}
	}
	return out
}

func firstNonEmptyLearning(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
