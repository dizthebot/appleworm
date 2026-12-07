package learning

import (
	"fmt"
	"regexp"
	"strings"
)

// An ignored-submission or suspicious-crash row for a finding that is ALREADY an open escalation is not a
// silently-dropped Gate-0 artifact: it is the same bug the loop is actively converting, re-observed on the next
// cycle. Before this, each such re-observation had to be cleared by a manual `ignored-audit record` /
// `crash-audit record`, so a single packaged-but-held finding (e.g. the ImageIOXPCService ETC write, open at
// stage pc) re-tripped HEALTH WARN every cycle. These typed auto-resolvers key off the escalation ledger
// (structured fields only), never off report/note prose, and are safe against Gate 0: they ACKNOWLEDGE a
// tracked artifact, they never retire the escalation or delete evidence.

// openEscalationForLead returns the open, lifecycle-eligible escalation whose LeadKey equals the row's lead.
func openEscalationForLead(lead string) (Escalation, bool) {
	lead = strings.ToLower(strings.TrimSpace(lead))
	if lead == "" {
		return Escalation{}, false
	}
	for _, e := range ListEscalations(string(StatusOpen)) {
		if strings.ToLower(strings.TrimSpace(e.LeadKey)) == lead {
			return e, true
		}
	}
	return Escalation{}, false
}

var crashProcTokenRE = regexp.MustCompile(`[^a-z0-9]+`)

func crashProcTokens(s string) []string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return nil
	}
	var out []string
	for _, tok := range crashProcTokenRE.Split(s, -1) {
		if len(tok) >= 4 { // ignore short noise tokens; a proc name like "ImageIOXPCService" survives
			out = append(out, tok)
		}
	}
	return out
}

// openEscalationCoversCrash returns the open escalation at stage >= artifact whose ComponentClass or Surface
// names the crashed proc. stage >= artifact means a distinct-victim artifact is already tracked for that proc,
// so flagging the same crash as an unreviewed suspicious signature is wrong. Matching is a whole-token compare
// of the proc against the escalation's typed ComponentClass/Surface fields, not a free-text substring scan.
func openEscalationCoversCrash(proc string) (Escalation, bool) {
	procTok := crashProcTokens(proc)
	if len(procTok) == 0 {
		return Escalation{}, false
	}
	for _, e := range ListEscalations(string(StatusOpen)) {
		if stageRank(e.Stage) < stageRank(StageArtifact) {
			continue
		}
		have := map[string]bool{}
		for _, t := range crashProcTokens(e.ComponentClass) {
			have[t] = true
		}
		for _, t := range crashProcTokens(e.Surface) {
			have[t] = true
		}
		allMatch := true
		for _, t := range procTok {
			if !have[t] {
				allMatch = false
				break
			}
		}
		if allMatch {
			return e, true
		}
	}
	return Escalation{}, false
}

// ReconcileCrashCorpusAuditAutoResolutions records deterministic resolutions for suspicious crash signatures
// whose exact proc is already an open escalation at stage >= artifact. It mirrors the ignored-submission
// auto-reconciler so the suspicious queue stays focused on genuinely new crashes without an LLM cycle.
func ReconcileCrashCorpusAuditAutoResolutions(opts CrashCorpusAuditOptions) (int, error) {
	audit := AuditCrashCorpus(opts)
	resolved := 0
	for _, row := range audit.Rows {
		esc, ok := openEscalationCoversCrash(row.Proc)
		if !ok {
			continue
		}
		res := CrashCorpusAuditResolution{
			RowKey:      row.RowKey,
			Path:        row.Path,
			Proc:        row.Proc,
			FaultingFn:  row.FaultingFn,
			Verdict:     row.Verdict,
			Disposition: "reopened-escalation",
			Note: fmt.Sprintf("auto-resolved: proc %s already tracked by open escalation %s at stage %s; crash artifact is acknowledged, not ignored",
				row.Proc, esc.LeadKey, esc.Stage),
		}
		if err := RecordCrashCorpusAuditResolution(res); err != nil {
			return resolved, err
		}
		resolved++
	}
	return resolved, nil
}
