package main

import (
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Reserved critical-impact lane.
//
// Measured 2026-12-13: ~10 of 101 hunter model calls targeted kernel leads although 44 of 260 open
// escalations were kernel-domain, because no lane was reserved by IMPACT -- kernel work only arrived
// incidentally through high-reward-lead / cve-miss-review / escalation / conversion-pressure.
//
// This file adds (1) a typed impact_class on every yielded row, derived ONLY from typed sources
// (learning.ImpactClass SSOT: escalation typed fields, the CVE matrix Category/Component columns, the
// zero-click-scout queue kind), and (2) a bounded share of the served window reserved for eligible
// S/A/B-class leads. The reservation only ADDS priority: unknown-class rows keep every existing lane,
// unused slots fall back to the normal order, and a reserved slot is only given to a row that every
// existing hold already admits (walled / parked / cooling-down / hard-blocked / leased / blocked-status
// rows are never promoted).

const criticalImpactDefaultSharePct = 25

// criticalImpactSharePct is the reserved share of the window, percent. 0 disables the reservation.
func criticalImpactSharePct() int {
	pct := envIntDefault("APPLEWORM_CRITICAL_IMPACT_SHARE_PCT", criticalImpactDefaultSharePct)
	if pct < 0 {
		return 0
	}
	if pct > 50 {
		return 50
	}
	return pct
}

// criticalImpactEscalationIndex indexes open escalations by queue key (alias twins collapse; the
// higher class wins so a twin can never hide a class).
func criticalImpactEscalationIndex(escs []learning.Escalation, outcomes []learning.OutcomeEvent) map[string]learning.Escalation {
	out := map[string]learning.Escalation{}
	byLead := learning.ImpactClassByLead(outcomes)
	for _, e := range escs {
		if e.Status != learning.StatusOpen {
			continue
		}
		key := learning.EscalationQueueKey(e.LeadKey)
		if key == "" {
			continue
		}
		// Rows opened before the producer stamped the class are classified from the lead's typed
		// outcome columns (read-time join; nothing is written).
		e.ImpactClass = learning.MaxImpactClass(e.ImpactClass, byLead[key])
		if prev, ok := out[key]; ok && learning.EscalationImpactClass(prev).Rank() >= learning.EscalationImpactClass(e).Rank() {
			continue
		}
		out[key] = e
	}
	return out
}

// annotateYieldImpactClass stamps the typed class on each row. Sources, highest tier wins: the
// escalation's typed class, the CVE matrix Component/Category columns, and the typed zero-click-scout
// queue kind. Prose (Why, Vicinity, next command) is never read.
func annotateYieldImpactClass(items []yieldNextItem, esc map[string]learning.Escalation) []yieldNextItem {
	for i := range items {
		var class learning.ImpactClass
		if e, ok := esc[learning.EscalationQueueKey(items[i].LeadKey)]; ok {
			class = learning.MaxImpactClass(class, learning.EscalationImpactClass(e))
		}
		if items[i].CVEComponent != "" || items[i].CVECategory != "" {
			class = learning.MaxImpactClass(class, learning.ImpactClassForCVE(items[i].CVEComponent, items[i].CVECategory))
		}
		if items[i].Kind == yieldQueueKindZeroClickScout {
			class = learning.MaxImpactClass(class, learning.ImpactZeroClickRCE)
		}
		if class.Critical() {
			items[i].ImpactClass = string(class)
		}
	}
	return items
}

// criticalImpactGates carries the existing eligibility holds the reservation must honor.
type criticalImpactGates struct {
	Now         int64
	Withheld    map[string]learning.EscalationWithhold // walled / zero-progress parked, by queue key
	HardBlocked map[string]string                      // resource blocker / broken tool contract / pre-target park
	Cooling     map[string]bool                        // stale no-progress cooldown
	Stages      map[string]learning.Stage              // escalation stage by queue key
	Leased      func(leadKey string) bool              // active lease; nil = none
}

func buildCriticalImpactGates(opts yieldNextOptions) criticalImpactGates {
	now := time.Now().Unix()
	g := criticalImpactGates{
		Now:         now,
		Withheld:    learning.EscalationQueueWithholds(now),
		HardBlocked: map[string]string{},
		Cooling:     map[string]bool{},
		Stages:      map[string]learning.Stage{},
		Leased:      yieldNextLeadLeaseActive,
	}
	for k, v := range learning.EscalationHardLeaseBlocks(now) {
		g.HardBlocked[learning.EscalationQueueKey(k)] = v
	}
	for key, e := range criticalImpactEscalationIndex(opts.openEscalations, opts.outcomes) {
		g.Stages[key] = e.Stage
		if learning.EscalationCoolingDown(e, now) {
			g.Cooling[key] = true
		}
	}
	return g
}

func criticalImpactLeadID(it yieldNextItem) string {
	if k := learning.EscalationQueueKey(it.LeadKey); k != "" {
		return k
	}
	return strings.TrimSpace(it.LeadKey)
}

func (g criticalImpactGates) eligible(it yieldNextItem) bool {
	if !learning.ImpactClass(it.ImpactClass).Critical() {
		return false
	}
	if it.HardwareGated || it.BlockerClass != "" || it.BlockedNextCommand != "" || yieldNextFrontBlockedStatus(it) {
		return false
	}
	id := criticalImpactLeadID(it)
	if id == "" {
		return false
	}
	if _, w := g.Withheld[id]; w {
		return false
	}
	if _, b := g.HardBlocked[id]; b || g.Cooling[id] {
		return false
	}
	if g.Leased != nil && g.Leased(it.LeadKey) {
		return false
	}
	return true
}

func (g criticalImpactGates) stage(it yieldNextItem) learning.Stage {
	if it.Stage != "" {
		return learning.Stage(it.Stage)
	}
	return g.Stages[criticalImpactLeadID(it)]
}

// reserveCriticalImpactSlots guarantees eligible S/A/B-class rows a bounded share of the first
// `limit` rows. Candidates beyond the window are ranked by escalation stage (higher first), then
// existing priority, then tier; one row per lead; they replace non-critical rows from the window
// tail (which move just past the window, order preserved). Fewer eligible rows than slots means the
// remaining slots simply stay with the normal order. Never drops a row.
func reserveCriticalImpactSlots(items []yieldNextItem, limit, sharePct int, g criticalImpactGates) []yieldNextItem {
	n := limit
	if sharePct <= 0 || n <= 0 || len(items) <= n {
		return items
	}
	reserve := (n*sharePct + 99) / 100
	if reserve < 1 {
		reserve = 1
	}
	inWindow := map[string]bool{}
	served := 0
	for _, it := range items[:n] {
		if g.eligible(it) {
			served++
			inWindow[criticalImpactLeadID(it)] = true
		}
	}
	need := reserve - served
	if need <= 0 {
		return items
	}
	type cand struct {
		idx   int
		stage int
	}
	var cands []cand
	for i := n; i < len(items); i++ {
		if g.eligible(items[i]) && !inWindow[criticalImpactLeadID(items[i])] {
			cands = append(cands, cand{i, learning.ImpactStageRank(g.stage(items[i]))})
		}
	}
	sort.SliceStable(cands, func(a, b int) bool {
		ia, ib := items[cands[a].idx], items[cands[b].idx]
		if cands[a].stage != cands[b].stage {
			return cands[a].stage > cands[b].stage
		}
		// Tier before priority: at the same rung a kernel-LPE / sandbox-escape lead outranks a
		// TCC / root-privesc one regardless of lane priority numbers.
		if ra, rb := learning.ImpactClass(ia.ImpactClass).Rank(), learning.ImpactClass(ib.ImpactClass).Rank(); ra != rb {
			return ra > rb
		}
		return ia.Priority > ib.Priority
	})
	var taken []int
	seen := map[string]bool{}
	for _, c := range cands {
		id := criticalImpactLeadID(items[c.idx])
		if seen[id] {
			continue
		}
		seen[id] = true
		taken = append(taken, c.idx)
		if len(taken) == need {
			break
		}
	}
	// Evict non-critical rows from the window tail, one per promoted row.
	evict := map[int]bool{}
	for i := n - 1; i >= 0 && len(evict) < len(taken); i-- {
		it := items[i]
		if learning.ImpactClass(it.ImpactClass).Critical() || it.Kind == "blocker-unlock" {
			continue
		}
		evict[i] = true
	}
	if len(evict) < len(taken) {
		taken = taken[:len(evict)]
	}
	if len(taken) == 0 {
		return items
	}
	takenSet := map[int]bool{}
	for _, i := range taken {
		takenSet[i] = true
	}
	var window, tailEvicted, rest []yieldNextItem
	for i, it := range items {
		switch {
		case i < n && evict[i]:
			tailEvicted = append(tailEvicted, it)
		case i < n:
			window = append(window, it)
		case !takenSet[i]:
			rest = append(rest, it)
		}
	}
	for j, idx := range taken {
		row := items[idx]
		row.CriticalReserved = true
		at := 3 + 3*j
		if at > len(window) {
			at = len(window)
		}
		window = append(window, yieldNextItem{})
		copy(window[at+1:], window[at:])
		window[at] = row
	}
	out := make([]yieldNextItem, 0, len(items))
	out = append(out, window...)
	out = append(out, tailEvicted...)
	return append(out, rest...)
}
