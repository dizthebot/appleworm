package integrity

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/types"
)

// Options controls local grounding checks for agent output.
type Options struct {
	VerifyPaths bool
}

// AssessAgentResult returns concrete integrity issues for hallucination,
// unsupported claims, and stalled progress. It never proves a finding valid;
// it only decides whether the output is safe enough to route to local tools.
func AssessAgentResult(result *types.AgentResult, opts Options) []types.IntegrityIssue {
	if result == nil {
		return []types.IntegrityIssue{issue("nil_result", "high", "agent returned nil result", "")}
	}

	var issues []types.IntegrityIssue
	rawLower := strings.ToLower(result.RawOutput + "\n" + result.ErrorMessage)

	if result.Status == "parse_error" {
		issues = append(issues, issue("schema_failure", "medium", "agent output did not satisfy the required JSON schema", trim(result.ErrorMessage, 500)))
	}
	if result.Status == "failure" || result.Status == "timeout" {
		issues = append(issues, issue("agent_failure", "medium", fmt.Sprintf("agent finished with status %q", result.Status), trim(result.ErrorMessage, 500)))
	}
	if len(result.Findings) == 0 && looksLikeStall(rawLower) {
		issues = append(issues, issue("no_progress", "medium", "agent repeated generic analysis language without new findings or artifacts", firstMatchingPhrase(rawLower, stallPhrases)))
	}
	if strings.Contains(rawLower, "should i") || strings.Contains(rawLower, "do you want me") || strings.Contains(rawLower, "want me to continue") {
		issues = append(issues, issue("generic_question", "high", "agent asked for permission instead of emitting a next action or result", "permission-style prompt detected"))
	}

	for _, finding := range result.Findings {
		findingText := strings.ToLower(finding.Description + "\n" + finding.Evidence)
		if containsAny(findingText, hedgePhrases) {
			issues = append(issues, issue("hedged_claim", "medium", "finding uses hedged impact language that cannot pass submission gates", firstMatchingPhrase(findingText, hedgePhrases)))
		}
		if strings.TrimSpace(finding.Evidence) == "" {
			issues = append(issues, issue("unsupported_claim", "high", "finding has no evidence field", finding.ID))
			continue
		}
		if !strings.Contains(finding.Evidence, "CMD:") && !strings.Contains(finding.Evidence, "OUTPUT:") {
			issues = append(issues, issue("weak_evidence_contract", "medium", "finding evidence does not include command/output markers", trim(finding.Evidence, 500)))
		}
		if opts.VerifyPaths {
			for _, p := range evidencePaths(finding.Evidence) {
				if _, err := os.Stat(p); err != nil {
					issues = append(issues, issue("fabricated_path", "high", "finding references a path that does not exist on this host", p))
				}
			}
		}
	}

	return issues
}

func looksLikeStall(s string) bool {
	return containsAny(s, stallPhrases)
}

var stallPhrases = []string{
	"need more analysis",
	"further investigation required",
	"this looks interesting",
	"could be exploitable",
	"may be exploitable",
	"i need more context",
	"cannot determine",
	"not enough information",
}

var hedgePhrases = []string{
	"could allow",
	"could potentially",
	"may allow",
	"may enable",
	"might allow",
	"potentially enables",
	"likely exploitable",
}

func containsAny(s string, phrases []string) bool {
	for _, p := range phrases {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func firstMatchingPhrase(s string, phrases []string) string {
	for _, p := range phrases {
		if strings.Contains(s, p) {
			return p
		}
	}
	return ""
}

func issue(kind, severity, description, evidence string) types.IntegrityIssue {
	return types.IntegrityIssue{
		Type:        kind,
		Severity:    severity,
		Description: description,
		Evidence:    evidence,
		DetectedAt:  time.Now().UTC(),
	}
}

func evidencePaths(evidence string) []string {
	var out []string
	for _, line := range strings.Split(evidence, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "PATH:") {
			continue
		}
		p := strings.TrimSpace(strings.TrimPrefix(line, "PATH:"))
		if !strings.HasPrefix(p, "/") {
			continue
		}
		p = strings.TrimRight(p, ".,);]\"'")
		for _, sep := range []string{";", "\t"} {
			if i := strings.Index(p, sep); i > 0 {
				p = p[:i]
			}
		}
		out = append(out, p)
	}
	return out
}

func trim(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
