package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// challengeEntry mirrors one row of data/rejection_challenges.jsonl.
type challengeEntry struct {
	Ticket             string `json:"ticket"`
	Surface            string `json:"surface"`
	AppleReason        string `json:"apple_reason"`
	Verdict            string `json:"verdict"`
	Priority           int    `json:"priority"`
	CapExemptComment   bool   `json:"cap_exempt_comment"`
	RE                 string `json:"re"`
	OverturnExperiment string `json:"overturn_experiment"`
	HW                 string `json:"hw"`
}

// challengeVerdictActionable is an EXACT-verdict allowlist (structured, not substring): only these
// verdicts are surfaced as live challenge work. REMOVED-second-strike / DEAD-* / needs-RE-leans-dead
// are excluded so a second-strike rejection on a removal-threat program is never re-worked.
var challengeVerdictActionable = map[string]bool{
	"challengeable":       true,
	"conditional":         true,
	"needs-RE":            true,
	"needs-RE-regression": true,
}

func loadChallenges() ([]challengeEntry, error) {
	b, err := os.ReadFile(filepath.Join("data", "rejection_challenges.jsonl"))
	if err != nil {
		return nil, err
	}
	var out []challengeEntry
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var e challengeEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			continue // skip a malformed line, do not fail the whole queue
		}
		out = append(out, e)
	}
	return out, nil
}

func challengeClip(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// cmdChallengeList surfaces the CAP-EXEMPT rejection-challenge queue: actionable-verdict tickets whose
// rejection was evidentiary and where a NEW runtime artifact overturns it. The comment SEND stays
// operator-gated; the loop's job is only to produce the exact Gate-0 artifact Apple asked for.
func cmdChallengeList(args []string) {
	fs := flag.NewFlagSet("challenge-list", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "emit JSON")
	n := fs.Int("n", 6, "max entries")
	_ = fs.Parse(args)
	all, err := loadChallenges()
	if err != nil {
		if *asJSON {
			fmt.Println("[]")
		}
		return
	}
	var actionable []challengeEntry
	for _, e := range all {
		if challengeVerdictActionable[e.Verdict] && e.CapExemptComment {
			actionable = append(actionable, e)
		}
	}
	sort.SliceStable(actionable, func(i, j int) bool { return actionable[i].Priority < actionable[j].Priority })
	if *n > 0 && len(actionable) > *n {
		actionable = actionable[:*n]
	}
	if *asJSON {
		b, _ := json.MarshalIndent(actionable, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(actionable) == 0 {
		fmt.Println("(no actionable rejection challenges)")
		return
	}
	fmt.Println("CAP-EXEMPT REJECTION CHALLENGES -- a COMMENT on an existing rejected ticket is exempt from the submission cap (until 2026-08-09). Prefer a hw=none challenge over re-grinding a budget=blocked/saturated surface: reproduce the EXACT Gate-0 artifact Apple asked for in a DISTINCT victim, record it against lead 'rejection-challenge-<ticket>', then STOP. NEVER auto-send -- the operator sends the comment. Respect the hw gate (cynthion = needs the attached USB device).")
	for _, e := range actionable {
		hw := strings.TrimSpace(e.HW)
		if hw == "" || strings.EqualFold(hw, "none") {
			hw = "none (software-only)"
		}
		fmt.Printf("- [%s] p%d verdict=%s hw=%s :: %s\n", e.Ticket, e.Priority, e.Verdict, hw, challengeClip(e.Surface, 120))
		fmt.Printf("    apple_reason: %s\n", challengeClip(e.AppleReason, 200))
		fmt.Printf("    artifact-to-produce: %s\n", challengeClip(e.OverturnExperiment, 340))
	}
}
