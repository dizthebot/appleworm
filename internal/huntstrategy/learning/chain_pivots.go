package learning

import (
	"fmt"
	"sort"
)

// PivotPoint is one place where a unit of work moves the most expected value. Gain is the EV gained across
// ALL candidates if that hop's p became 1.
type PivotPoint struct {
	Kind   string  `json:"kind"` // pivot | row | gap
	ID     string  `json:"id"`
	Gain   float64 `json:"marginal_ev"`
	Chains int     `json:"chains"`
	Action string  `json:"action"`
}

// PivotWorkItem is an unverified catalog pivot with the concrete runtime check that would promote it.
type PivotWorkItem struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Mechanism string  `json:"mechanism"`
	Gain      float64 `json:"marginal_ev"`
	Chains    int     `json:"chains"`
	Verify    string  `json:"verify"`
	Record    string  `json:"record"`
}

// ChainPivotReport is the `chain pivots` output.
type ChainPivotReport struct {
	TargetBuild string          `json:"target_build"`
	BaselineEV  float64         `json:"baseline_ev"`
	Candidates  int             `json:"candidates"`
	Points      []PivotPoint    `json:"points"`
	WorkItems   []PivotWorkItem `json:"work_items"`
}

func pointKindOrder(k string) int {
	switch k {
	case "pivot":
		return 0
	case "row":
		return 1
	}
	return 2
}

func sumEV(cs []ChainCandidate) float64 {
	s := 0.0
	for _, c := range cs {
		s += c.EV
	}
	return s
}

// ChainPivotPoints ranks catalog pivots, existing rows and missing-hop gaps by marginal EV. A pivot's gain
// is measured, not estimated: the composer is re-run with that pivot proven on the target build and the
// total candidate EV difference is the gain.
func ChainPivotPoints(pool []ChainNode, probs ChainProbabilities, ctx ChainContext) ChainPivotReport {
	base := ChainCandidatesCtx(pool, probs, ctx)
	baseEV := sumEV(base)
	rep := ChainPivotReport{TargetBuild: ctx.TargetBuild, BaselineEV: baseEV, Candidates: len(base)}
	for _, p := range PivotCatalog() {
		if st := ctx.pivotStatus(p.ID); st == PivotProven || st == PivotRefuted {
			continue
		}
		after := ChainCandidatesCtx(pool, probs, ctx.withStatus(p.ID, PivotProven))
		gain := sumEV(after) - baseEV
		if gain <= 1e-9 {
			continue
		}
		chains := 0
		for _, c := range after {
			for _, id := range c.PivotIDs {
				if id == p.ID {
					chains++
					break
				}
			}
		}
		if p.Kind == PivotKindCombination {
			for _, c := range after {
				if c.Kind == ChainKindCombination {
					chains++
				}
			}
		}
		rep.Points = append(rep.Points, PivotPoint{Kind: "pivot", ID: p.ID, Gain: gain, Chains: chains, Action: pivotAction(p.ID, p.Verify)})
		rep.WorkItems = append(rep.WorkItems, PivotWorkItem{ID: p.ID, Kind: p.Kind, Mechanism: p.Mechanism, Gain: gain, Chains: chains, Verify: p.Verify,
			Record: fmt.Sprintf("appleworm-mem pivot record -id %s -build %s -verdict proven|refuted|blocked -artifact <ref>", p.ID, ctx.TargetBuild)})
	}
	rowGain, rowChains := map[string]float64{}, map[string]int{}
	for _, c := range base {
		seen := map[string]bool{}
		for _, l := range c.leaves {
			if l.Complete || l.P <= 0 || seen[l.LeadKey] {
				continue
			}
			seen[l.LeadKey] = true
			rowGain[l.LeadKey] += c.EV/l.P - c.EV
			rowChains[l.LeadKey]++
		}
	}
	for lead, g := range rowGain {
		if g > 1e-9 {
			rep.Points = append(rep.Points, PivotPoint{Kind: "row", ID: lead, Gain: g, Chains: rowChains[lead], Action: fmt.Sprintf("drive %s to a distinct-victim Gate-0 artifact", lead)})
		}
	}
	for _, g := range ChainGaps(pool, probs) {
		act := g.Convert
		if act == "" {
			act = fmt.Sprintf("find a lead that grants %s starting from %s", g.To, g.From)
		}
		rep.Points = append(rep.Points, PivotPoint{Kind: "gap", ID: fmt.Sprintf("%s>%s|%s", g.From, g.To, g.VictimContext), Gain: g.EV, Chains: g.BlockedChains, Action: act})
	}
	for _, g := range ChainPartnerGaps(pool, probs) {
		rep.Points = append(rep.Points, PivotPoint{Kind: "gap", ID: fmt.Sprintf("%s>%s|%s|partner", g.From, g.To, g.VictimContext), Gain: g.EV, Chains: g.BlockedChains, Action: g.Convert})
	}
	sort.SliceStable(rep.Points, func(i, j int) bool {
		if rep.Points[i].Gain != rep.Points[j].Gain {
			return rep.Points[i].Gain > rep.Points[j].Gain
		}
		// on equal gain a cheap pivot verification outranks driving a row, which outranks hunting a new link
		if oi, oj := pointKindOrder(rep.Points[i].Kind), pointKindOrder(rep.Points[j].Kind); oi != oj {
			return oi < oj
		}
		return rep.Points[i].ID < rep.Points[j].ID
	})
	sort.SliceStable(rep.WorkItems, func(i, j int) bool {
		if rep.WorkItems[i].Gain != rep.WorkItems[j].Gain {
			return rep.WorkItems[i].Gain > rep.WorkItems[j].Gain
		}
		return rep.WorkItems[i].ID < rep.WorkItems[j].ID
	})
	return rep
}

// LiveChainPivotPoints reads the CURRENT escalation rows (no writes) and ranks the pivot points.
func LiveChainPivotPoints(exclude ChainExcluder, ctx ChainContext) ChainPivotReport {
	var rows []Escalation
	withEscalationLock(func() {
		for _, e := range readEscalations() {
			rows = append(rows, e)
		}
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].LeadKey < rows[j].LeadKey })
	return ChainPivotPoints(ChainNodePool(rows, exclude), ChainHistory(rows), ctx)
}
