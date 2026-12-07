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

// Intervention records a self-improvement change the Overseer made, plus the reward
// baseline at that moment, so its EFFECTIVENESS can be judged later (did reward rise
// after?). This is the Elephantasm "intervention history + effectiveness" element from
// hermes-alpha's Overseer/Hunter architecture, and the piece the old 179x self-
// improvement loop never had: it never measured whether a change helped, so it repeated
// the same change forever. The Overseer reads `effect` before making another change of
// the same kind.
type Intervention struct {
	Unix         int64   `json:"unix"`
	Tier         string  `json:"tier"` // soft | skill | model | loop
	Change       string  `json:"change"`
	Scope        string  `json:"scope,omitempty"`       // class/surface the change targeted; "" = global
	ActiveFrom   int64   `json:"active_from,omitempty"` // when the change actually takes effect (skills load next session)
	BaselineMean float64 `json:"baseline_mean"`
	BaselineN    int     `json:"baseline_n"`
}

var ivMu sync.Mutex

func interventionFile() string { return dataPath("interventions.jsonl") }

// interventionMinN is the minimum number of in-scope attempts that must accrue AFTER a change takes
// effect before its effectiveness gets a verdict. Below it the verdict is PENDING, not HELPED/HURT —
// this stops a single lucky (or unlucky) outcome from flipping the judgement on noise, the biggest
// flaw in the old attribution (any one novel crash marked every recent intervention HELPED).
const interventionMinN = 5

// RecordIntervention stamps the current reward trend as the baseline and appends the change (global
// scope, effective immediately). window<=0 uses the full history for the baseline.
func RecordIntervention(tier, change string, window int) Intervention {
	return RecordInterventionScoped(tier, change, "", window, 0)
}

// RecordInterventionScoped records a self-improvement change whose effect should be judged only over a
// SCOPE (a win-class or surface substring the change targeted) and only from activeFrom onward (skills
// load next session, so their effect must not be measured from reward that accrued before they were
// live). scope=="" is global; activeFrom<=0 means effective now.
func RecordInterventionScoped(tier, change, scope string, window int, activeFrom int64) Intervention {
	scope = strings.TrimSpace(scope)
	var base TrendStat
	if scope == "" {
		base = RewardTrend(window)
	} else {
		base = RewardSinceScoped(0, scope) // scoped "before" so it is comparable to the scoped "after"
	}
	now := time.Now().Unix()
	if activeFrom <= 0 {
		activeFrom = now
	}
	iv := Intervention{
		Unix: now, Tier: strings.TrimSpace(tier), Change: strings.TrimSpace(change),
		Scope: scope, ActiveFrom: activeFrom, BaselineMean: base.MeanReward, BaselineN: base.N,
	}
	ivMu.Lock()
	defer ivMu.Unlock()
	if line, err := json.Marshal(iv); err == nil {
		_ = appendLineLocked(interventionFile(), append(line, '\n'))
	}
	return iv
}

func loadInterventions() []Intervention {
	ivMu.Lock()
	defer ivMu.Unlock()
	f, err := os.Open(interventionFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Intervention
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var iv Intervention
		if json.Unmarshal(sc.Bytes(), &iv) == nil && iv.Unix > 0 {
			out = append(out, iv)
		}
	}
	return out
}

// ValidateInterventionScope prevents the overseer from repeating an intervention in an exact scope
// whose latest measured change was already ineffective. A narrower scope remains admissible because
// it represents a distinct causal hypothesis instead of another fleet-wide retry of the same class.
func ValidateInterventionScope(scope string) error {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return nil
	}
	ivs := loadInterventions()
	events := prepareInterventionOutcomes(allOutcomeEvents())
	for i := len(ivs) - 1; i >= 0; i-- {
		iv := ivs[i]
		if !strings.EqualFold(strings.TrimSpace(iv.Scope), scope) {
			continue
		}
		since := iv.ActiveFrom
		if since <= 0 {
			since = iv.Unix
		}
		after := scopedTrendFromPrepared(events, since, iv.Scope)
		if after.N < interventionMinN {
			continue
		}
		delta := after.MeanReward - iv.BaselineMean
		if delta <= 0.5 {
			return fmt.Errorf("latest exact scope %q is already NO-HELP/HURT (%+.2f over %d in-scope attempts); use a narrower causal scope or a different measured target", scope, delta, after.N)
		}
		return nil
	}
	return nil
}

// JudgeInterventions reports, for each recorded intervention, whether the reward AFTER
// it beat the baseline before it. This is the compounding check the Overseer needs so it
// stops repeating changes that do not help (the anti-179 discipline at the meta level).
func JudgeInterventions() string {
	ivs := loadInterventions()
	if len(ivs) == 0 {
		return ""
	}
	events := allOutcomeEvents()                          // read the ledger ONCE for all interventions (was a full scan per intervention)
	preparedEvents := prepareInterventionOutcomes(events) // normalize/classify ONCE, outside the intervention loop
	var b strings.Builder
	b.WriteString("INTERVENTION EFFECTIVENESS — did each self-change raise the payoff of what it TARGETED? Verdict is PENDING until enough in-scope attempts accrue, so noise cannot fake HELPED. Stop repeating NO-HELP/HURT; double down on HELPED.\n")
	for _, iv := range ivs {
		since := iv.ActiveFrom
		if since <= 0 {
			since = iv.Unix
		}
		after := scopedTrendFromPrepared(preparedEvents, since, iv.Scope)
		scopeLabel := iv.Scope
		if scopeLabel == "" {
			scopeLabel = "global"
		}
		var verdict string
		switch {
		case after.N < interventionMinN:
			verdict = fmt.Sprintf("PENDING (%d/%d in-scope attempts, scope=%s)", after.N, interventionMinN, scopeLabel)
		default:
			delta := after.MeanReward - iv.BaselineMean
			switch {
			case delta > 0.5:
				verdict = fmt.Sprintf("HELPED (+%.2f over %d in-scope, %d novel, scope=%s)", delta, after.N, after.NovelCrashes, scopeLabel)
			case delta < -0.5:
				verdict = fmt.Sprintf("HURT (%.2f over %d in-scope, scope=%s)", delta, after.N, scopeLabel)
			default:
				verdict = fmt.Sprintf("NO-HELP (%+.2f over %d in-scope, scope=%s)", delta, after.N, scopeLabel)
			}
		}
		b.WriteString(fmt.Sprintf("- [%s] %s -> %s\n", iv.Tier, iv.Change, verdict))
	}
	return b.String()
}
