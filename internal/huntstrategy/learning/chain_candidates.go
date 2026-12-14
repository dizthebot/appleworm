package learning

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// Chain candidates: the DEFAULT-OPEN chain composer. Every escalation row with typed positions is a
// node (any stage, any status), minus an explicit typed exclusion list (the primitive does not exist
// on the current build). A candidate needs only type compatibility; "composable now" additionally
// needs every link at primitive depth or deeper. Nothing here reads prose: positions come from
// position.go (the single lattice), the payout class from ChainImpactClass, the tier value from
// ImpactClass.Rank, and every completion probability is recomputed from the escalation history.

const (
	ChainMaxLinks     = 4  // longest path, in links
	ChainTopKPerClass = 25 // candidates kept per impact class
	ChainBeamWidth    = 12 // successors expanded per hop (highest completion probability first)
	// ChainProbFloor keeps a never-converting stage from zeroing a whole chain's EV.
	ChainProbFloor = 0.02
	// ChainHopMismatchFactor down-weights a hop whose victim contexts are known to differ.
	ChainHopMismatchFactor = 0.5
	// ChainPerSignatureCap bounds near-duplicate chains: candidates that differ only in links that are
	// already proven share one signature (the still-incomplete links), so one weak link cannot fill a class.
	ChainPerSignatureCap = 2
	ChainDemandTopN      = 10 // non-composable chains whose weakest link is steered
	ChainDemandBonusCap  = 12 // max yield-next priority added to one row (lanes span ~130-180)
)

// Link sources: how a node entered the pool.
const (
	ChainLinkSourceSubmitted  = "submitted"  // a sent/ticketed finding: a PROVEN link, chaining onto it is a tier-upgrade addendum
	ChainLinkSourceEscalation = "escalation" // any other escalation row
)

// Typed exclusion reasons: the primitive does not exist on the current build.
const (
	ChainExcludeKilledFP = "killed-fp"
	ChainExcludePatched  = "patched"
)

// Candidate kinds.
const (
	ChainKindPath        = "path"
	ChainKindRungUpgrade = "rung-upgrade" // leak + write in one domain
)

// ChainNode is the typed projection of one escalation identity.
type ChainNode struct {
	LeadKey        string    `json:"lead_key"`
	Identity       string    `json:"identity"`
	Surface        string    `json:"surface,omitempty"`
	ComponentClass string    `json:"component_class,omitempty"`
	Requires       Position  `json:"requires"`
	Grants         Position  `json:"grants"`
	GrantRung      string    `json:"grant_rung,omitempty"`
	Stage          Stage     `json:"stage"`
	Status         EscStatus `json:"status"`
	LinkSource     string    `json:"link_source"`
	Excluded       string    `json:"excluded,omitempty"`
}

func (n ChainNode) typed() bool { return n.Requires.Known() && n.Grants.Known() }

// Open reports a row the hunter can still work (steerable).
func (n ChainNode) Open() bool { return n.Status == StatusOpen }

// ChainExcluder returns a typed exclusion reason ("" = keep) for an escalation row.
type ChainExcluder func(Escalation) string

// DefaultChainExcluder excludes only rows whose primitive is proven absent on the current build: an
// exact killed-fp ledger match (or the typed killed-fp terminal marker) and a sufficient patch check
// anchored to exactly the current build. Walled-for-impact, held and parked rows stay in.
func DefaultChainExcluder(build string) ChainExcluder {
	return func(e Escalation) string {
		if e.WallReason == killedFalsePositiveTerminalReason || FalsePositiveKilledEscalation(e) {
			return ChainExcludeKilledFP
		}
		if build != "" {
			if ok, _ := PatchSufficiencyVerified(e.LeadKey, build); ok {
				return ChainExcludePatched
			}
		}
		return ""
	}
}

func chainNodeBetter(a, b ChainNode) bool {
	if a.typed() != b.typed() {
		return a.typed()
	}
	if (a.Excluded == "") != (b.Excluded == "") {
		return a.Excluded == ""
	}
	if (a.LinkSource == ChainLinkSourceSubmitted) != (b.LinkSource == ChainLinkSourceSubmitted) {
		return a.LinkSource == ChainLinkSourceSubmitted
	}
	if ra, rb := ImpactStageRank(a.Stage), ImpactStageRank(b.Stage); ra != rb {
		return ra > rb
	}
	return a.LeadKey < b.LeadKey
}

// ChainNodePool projects every escalation row onto a node, one per routing identity (best twin wins).
// Untyped rows stay in the pool (visible, counted) but never compose.
func ChainNodePool(rows []Escalation, exclude ChainExcluder) []ChainNode {
	best := map[string]ChainNode{}
	for _, e := range rows {
		id := leadRoutingIdentity(e.LeadKey)
		if id == "" {
			continue
		}
		n := ChainNode{LeadKey: e.LeadKey, Identity: id, Surface: e.Surface, ComponentClass: e.ComponentClass,
			Requires: e.Requires, Grants: e.Grants, GrantRung: e.GrantRung, Stage: e.Stage, Status: e.Status,
			LinkSource: ChainLinkSourceEscalation}
		if e.Status == StatusSubmitted {
			n.LinkSource = ChainLinkSourceSubmitted
		}
		if exclude != nil {
			n.Excluded = exclude(e)
		}
		if cur, ok := best[id]; !ok || chainNodeBetter(n, cur) {
			best[id] = n
		}
	}
	out := make([]ChainNode, 0, len(best))
	for _, n := range best {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

// ChainProbabilities are the per-stage conversion rates measured from the escalation history on EVERY
// run (Laplace-smoothed, floored). No stage constant is hardcoded.
type ChainProbabilities struct {
	Rows                int     `json:"rows"`
	BoundaryToPrimitive float64 `json:"boundary_to_primitive"`
	PrimitiveToArtifact float64 `json:"primitive_to_artifact"`
}

func laplace(k, n int) float64 {
	return math.Max(ChainProbFloor, float64(k+1)/float64(n+2))
}

// ChainHistory derives the stage conversion rates: among identities that ever sat at rung r, the
// fraction that reached rung r+1 (rank: boundary 0, primitive 1, artifact-or-deeper 2).
func ChainHistory(rows []Escalation) ChainProbabilities {
	maxRank := map[string]int{}
	for _, e := range rows {
		id := leadRoutingIdentity(e.LeadKey)
		if id == "" {
			continue
		}
		if cur, ok := maxRank[id]; r0(e) > cur || !ok {
			maxRank[id] = r0(e)
		}
	}
	var atLeast [3]int
	for _, r := range maxRank {
		for i := 0; i < 3; i++ {
			if r >= i {
				atLeast[i]++
			}
		}
	}
	return ChainProbabilities{
		Rows:                len(maxRank),
		BoundaryToPrimitive: laplace(atLeast[1], atLeast[0]),
		PrimitiveToArtifact: laplace(atLeast[2], atLeast[1]),
	}
}

func r0(e Escalation) int { return ImpactStageRank(e.Stage) }

// Link is the completion probability of a link currently at stage s: 1 once at artifact depth or
// deeper (or a submitted finding), else the product of the remaining conversion rates.
func (p ChainProbabilities) Link(n ChainNode) float64 {
	if n.LinkSource == ChainLinkSourceSubmitted {
		return 1
	}
	switch r := ImpactStageRank(n.Stage); {
	case r >= 2:
		return 1
	case r == 1:
		return p.PrimitiveToArtifact
	default:
		return math.Max(ChainProbFloor, p.BoundaryToPrimitive*p.PrimitiveToArtifact)
	}
}

// linkComplete reports a link already proven at artifact depth or deeper.
func linkComplete(n ChainNode) bool {
	return n.LinkSource == ChainLinkSourceSubmitted || ImpactStageRank(n.Stage) >= 2
}

// linkDepth reports a link usable by the bridge/PoC lane (primitive or deeper).
func linkDepth(n ChainNode) bool {
	return n.LinkSource == ChainLinkSourceSubmitted || StageIsLinkDepth(n.Stage)
}

// ChainLink is one hop of a candidate with its measured completion probability.
type ChainLink struct {
	ChainNode
	P        float64 `json:"p"`
	Complete bool    `json:"complete"`
}

// ChainCandidate is one type-compatible chain (or leak+write rung upgrade).
type ChainCandidate struct {
	ID            string      `json:"id"`
	Kind          string      `json:"kind"`
	Links         []ChainLink `json:"links"`
	Start         Position    `json:"start"`
	End           Position    `json:"end"`
	Impact        ImpactClass `json:"impact_class"`
	Tier          string      `json:"tier"`
	EV            float64     `json:"ev"`
	ProbProduct   float64     `json:"prob_product"`
	ComposableNow bool        `json:"composable_now"`
	// ComposableOpen: composable AND every link is an open row or a submitted finding (no walled/held link).
	ComposableOpen       bool    `json:"composable_open"`
	NeedsHopVerification bool    `json:"needs_hop_verification,omitempty"`
	WeakestLead          string  `json:"weakest_lead,omitempty"`
	WeakestRole          string  `json:"weakest_role,omitempty"`
	WeakestGain          float64 `json:"weakest_gain,omitempty"`
	NextAction           string  `json:"next_action,omitempty"`
}

func chainSameComponent(a, b ChainNode) bool {
	if a.Identity == b.Identity {
		return true
	}
	if a.ComponentClass != "" && b.ComponentClass != "" {
		return strings.EqualFold(a.ComponentClass, b.ComponentClass)
	}
	return a.Surface != "" && strings.EqualFold(a.Surface, b.Surface)
}

// chainHopMismatch is a TYPED victim-context mismatch: both component classes known and different,
// and the handoff lands in a position whose sandbox profile is per-victim (not domain-wide).
func chainHopMismatch(a, b ChainNode) bool {
	if a.ComponentClass == "" || b.ComponentClass == "" || strings.EqualFold(a.ComponentClass, b.ComponentClass) {
		return false
	}
	switch a.Grants {
	case PositionBrowserRenderer, PositionAppSandbox, PositionOtherUIDDaemon:
		return true
	}
	return false
}

// chainAdvances: link b must grant something the attacker does not already hold after a.
func chainAdvances(prevGrants Position, b ChainNode) bool {
	return !PositionSatisfies(prevGrants, b.Grants)
}

func chainSelfSpan(n ChainNode) ImpactClass { return ChainImpactClass(n.Requires, n.Grants) }

func chainID(links []ChainNode) string {
	ids := make([]string, len(links))
	for i, l := range links {
		ids[i] = l.Identity
	}
	return strings.Join(ids, " > ")
}

func chainPathPositions(links []ChainNode) (Position, Position) {
	return links[0].Requires, links[len(links)-1].Grants
}

// chainEnumerate returns every ordered type-compatible path of 1..maxLinks links over live nodes,
// expanding at most ChainBeamWidth successors per hop (highest link probability first).
func chainEnumerate(live []ChainNode, probs ChainProbabilities, maxLinks int) [][]ChainNode {
	order := func(s []ChainNode) {
		sort.SliceStable(s, func(i, j int) bool {
			pi, pj := probs.Link(s[i]), probs.Link(s[j])
			if pi != pj {
				return pi > pj
			}
			return s[i].Identity < s[j].Identity
		})
	}
	var out [][]ChainNode
	var walk func(path []ChainNode)
	walk = func(path []ChainNode) {
		out = append(out, append([]ChainNode(nil), path...))
		if len(path) >= maxLinks {
			return
		}
		last := path[len(path)-1]
		var next []ChainNode
		for _, b := range live {
			if !PositionSatisfies(last.Grants, b.Requires) || !chainAdvances(last.Grants, b) {
				continue
			}
			clash := false
			for _, p := range path {
				if chainSameComponent(p, b) {
					clash = true
					break
				}
			}
			if !clash {
				next = append(next, b)
			}
		}
		order(next)
		if len(next) > ChainBeamWidth {
			next = next[:ChainBeamWidth]
		}
		for _, b := range next {
			walk(append(path, b))
		}
	}
	for _, a := range live {
		walk([]ChainNode{a})
	}
	return out
}

func chainLivePool(pool []ChainNode) []ChainNode {
	var live []ChainNode
	for _, n := range pool {
		if n.Excluded == "" && n.typed() {
			live = append(live, n)
		}
	}
	return live
}

func chainSpanAdds(links []ChainNode) (ImpactClass, bool) {
	start, end := chainPathPositions(links)
	span := ChainImpactClass(start, end)
	if span.Rank() == 0 {
		return span, false
	}
	for _, l := range links {
		if span.Rank() <= chainSelfSpan(l).Rank() {
			return span, false
		}
	}
	return span, true
}

func buildCandidate(kind string, links []ChainNode, impact ImpactClass, probs ChainProbabilities) ChainCandidate {
	c := ChainCandidate{ID: chainID(links), Kind: kind, Impact: impact, Tier: impact.Tier(), ComposableNow: true, ProbProduct: 1}
	c.Start, c.End = chainPathPositions(links)
	if kind == ChainKindRungUpgrade {
		c.Start, c.End = links[1].Requires, links[1].Grants
	}
	factor := 1.0
	for i, l := range links {
		cl := ChainLink{ChainNode: l, P: probs.Link(l), Complete: linkComplete(l)}
		c.Links = append(c.Links, cl)
		c.ProbProduct *= cl.P
		if !linkDepth(l) {
			c.ComposableNow = false
		}
		if kind == ChainKindPath && i > 0 && chainHopMismatch(links[i-1], l) {
			c.NeedsHopVerification = true
			factor *= ChainHopMismatchFactor
		}
	}
	c.ProbProduct *= factor
	c.ComposableOpen = c.ComposableNow
	for _, l := range c.Links {
		if !l.Open() && l.LinkSource != ChainLinkSourceSubmitted {
			c.ComposableOpen = false
		}
	}
	c.EV = float64(impact.Rank()) * c.ProbProduct
	c.pickWeakest()
	return c
}

// pickWeakest chooses the incomplete link with the best value gain per remaining rung of work,
// preferring OPEN rows (steerable). Remaining work: boundary-stage rows owe two rungs, primitive one.
func (c *ChainCandidate) pickWeakest() {
	bestScore, bestOpen := -1.0, false
	for _, l := range c.Links {
		if l.Complete {
			continue
		}
		work := 1.0
		if ImpactStageRank(l.Stage) == 0 {
			work = 2
		}
		gain := c.EV/l.P - c.EV
		score := gain / work
		open := l.Open()
		if bestOpen && !open {
			continue
		}
		if (open && !bestOpen) || score > bestScore || (score == bestScore && l.LeadKey < c.WeakestLead) {
			bestScore, bestOpen = score, open
			c.WeakestLead, c.WeakestGain = l.LeadKey, gain
			c.WeakestRole = "weakest-link"
			if !open {
				c.WeakestRole = "weakest-link-not-open"
			}
			target := "primitive then a distinct-victim artifact"
			if ImpactStageRank(l.Stage) == 1 {
				target = "a distinct-victim Gate-0 artifact"
			}
			c.NextAction = fmt.Sprintf("drive %s (%s, %s -> %s) to %s", l.LeadKey, l.Stage, l.Requires, l.Grants, target)
		}
	}
	if c.WeakestLead == "" && c.ComposableNow {
		c.NextAction = "all links proven: compose the one-run bridge PoC"
	}
}

// signature identifies a candidate by the work it still needs: the incomplete links, or (fully proven)
// its sink. Chains sharing a signature are variants that differ only in already-proven links.
func (c ChainCandidate) signature() string {
	var open []string
	for _, l := range c.Links {
		if !l.Complete {
			open = append(open, l.Identity)
		}
	}
	if len(open) == 0 {
		return "proven:" + c.Links[len(c.Links)-1].Identity
	}
	return strings.Join(open, "+")
}

func sortCandidates(cs []ChainCandidate) {
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].EV != cs[j].EV {
			return cs[i].EV > cs[j].EV
		}
		return cs[i].ID < cs[j].ID
	})
}

func isWriteRung(r string) bool {
	return r == ips.RungRegisterControl || r == ips.RungArbitraryWrite
}

// ChainCandidates composes the pool into ranked candidates: multi-hop paths (2..ChainMaxLinks) and
// leak+write rung upgrades, bounded to ChainTopKPerClass per impact class (separately for composable-now
// and not-yet-composable chains).
func ChainCandidates(pool []ChainNode, probs ChainProbabilities) []ChainCandidate {
	live := chainLivePool(pool)
	seen := map[string]bool{}
	var all []ChainCandidate
	for _, links := range chainEnumerate(live, probs, ChainMaxLinks) {
		if len(links) < 2 {
			continue
		}
		span, ok := chainSpanAdds(links)
		if !ok {
			continue
		}
		c := buildCandidate(ChainKindPath, links, span, probs)
		if !seen[c.ID] {
			seen[c.ID] = true
			all = append(all, c)
		}
	}
	// Enabler edges: arbitrary-read (leak) + register-control/arbitrary-write in ONE domain.
	for _, leak := range live {
		if leak.GrantRung != ips.RungArbitraryRead {
			continue
		}
		for _, w := range live {
			if !isWriteRung(w.GrantRung) || leak.Requires != w.Requires || leak.Grants != w.Grants || chainSameComponent(leak, w) {
				continue
			}
			impact := ChainImpactClass(w.Requires, w.Grants)
			if impact.Rank() == 0 {
				continue
			}
			c := buildCandidate(ChainKindRungUpgrade, []ChainNode{leak, w}, impact, probs)
			if !seen[c.ID+"#rung"] {
				seen[c.ID+"#rung"] = true
				all = append(all, c)
			}
		}
	}
	sortCandidates(all)
	perClass := map[string]int{}
	perSig := map[string]int{}
	var out []ChainCandidate
	for _, c := range all {
		// Proven chains and not-yet-composable chains get separate budgets, so a pile of fully proven
		// variants can never crowd out the chains that still need steering.
		bucket := fmt.Sprintf("%s|%v", c.Impact, c.ComposableNow)
		sig := bucket + "|" + c.signature()
		if perClass[bucket] >= ChainTopKPerClass || perSig[sig] >= ChainPerSignatureCap {
			continue
		}
		perSig[sig]++
		perClass[bucket]++
		out = append(out, c)
	}
	return out
}

// ChainGap is aggregate demand for a transition no live node provides.
type ChainGap struct {
	From                  Position `json:"from"`
	To                    Position `json:"to"`
	VictimContext         string   `json:"victim_context,omitempty"`
	EV                    float64  `json:"ev"`
	BlockedChains         int      `json:"blocked_chains"`
	OnlyExcludedProviders bool     `json:"only_excluded_providers,omitempty"`
	ExampleChain          string   `json:"example_chain"`
}

// ChainGaps aggregates the EV of chains blocked by a missing transition: a live link B whose Requires
// has no live predecessor that forms a valid (privilege-adding, cross-component) composition. The
// missing link would run From -> To; From is the entry/low position that yields the best payout class.
// A predecessor that exists only among excluded nodes is flagged. The hypothetical new link is priced
// at the measured boundary-to-artifact rate.
func ChainGaps(pool []ChainNode, probs ChainProbabilities) []ChainGap {
	live := chainLivePool(pool)
	var excluded []ChainNode
	for _, n := range pool {
		if n.Excluded != "" && n.typed() {
			excluded = append(excluded, n)
		}
	}
	hasPred := func(set []ChainNode, b ChainNode) bool {
		for _, a := range set {
			if chainSameComponent(a, b) || !PositionSatisfies(a.Grants, b.Requires) || !chainAdvances(a.Grants, b) {
				continue
			}
			if _, ok := chainSpanAdds([]ChainNode{a, b}); ok {
				return true
			}
		}
		return false
	}
	pNew := math.Max(ChainProbFloor, probs.BoundaryToPrimitive*probs.PrimitiveToArtifact)
	byTail := map[string][]([]ChainNode){}
	for _, path := range chainEnumerate(live, probs, ChainMaxLinks-1) {
		byTail[path[0].Identity] = append(byTail[path[0].Identity], path)
	}
	agg := map[string]*ChainGap{}
	for _, b := range live {
		if b.Requires == PositionRemoteNetwork || b.Requires == PositionAdjacentWireless || b.Requires == PositionPhysicalUSB {
			continue // an entry position needs no predecessor
		}
		if hasPred(live, b) {
			continue
		}
		var bestFrom Position
		var bestEV float64
		var bestPath []ChainNode
		for _, path := range byTail[b.Identity] {
			end := path[len(path)-1].Grants
			for _, from := range Positions() {
				if from == PositionUnknown || PositionSatisfies(from, b.Requires) {
					continue
				}
				class := ChainImpactClass(from, end)
				gain := true
				for _, l := range path {
					if class.Rank() <= chainSelfSpan(l).Rank() {
						gain = false
					}
				}
				if class.Rank() == 0 || !gain {
					continue
				}
				ev := float64(class.Rank()) * pNew
				for _, l := range path {
					ev *= probs.Link(l)
				}
				if ev > bestEV {
					bestEV, bestFrom, bestPath = ev, from, path
				}
			}
		}
		if bestEV == 0 {
			continue
		}
		key := fmt.Sprintf("%s>%s|%s", bestFrom, b.Requires, b.ComponentClass)
		g := agg[key]
		if g == nil {
			g = &ChainGap{From: bestFrom, To: b.Requires, VictimContext: b.ComponentClass,
				OnlyExcludedProviders: hasPred(excluded, b), ExampleChain: "? > " + chainID(bestPath)}
			agg[key] = g
		}
		g.EV += bestEV
		g.BlockedChains++
	}
	out := make([]ChainGap, 0, len(agg))
	for _, g := range agg {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EV != out[j].EV {
			return out[i].EV > out[j].EV
		}
		return out[i].From+"|"+out[i].To+Position(out[i].VictimContext) < out[j].From+"|"+out[j].To+Position(out[j].VictimContext)
	})
	return out
}

// ChainDemandEntry is the steering bonus for one lead identity.
type ChainDemandEntry struct {
	Identity string  `json:"identity"`
	LeadKey  string  `json:"lead_key"`
	ChainID  string  `json:"chain_id"`
	EV       float64 `json:"ev"`
	Role     string  `json:"role"`
	Bonus    int     `json:"bonus"`
}

// ChainDemandPlan picks the top-N non-composable chains by EV and gives each one's weakest OPEN link a
// bonus scaled to its value gain (the largest gain earns ChainDemandBonusCap). N counts DISTINCT weak
// leads; a lead on several chains keeps its highest-EV chain. Pure: recomputed from the candidates every run, never cumulative.
func ChainDemandPlan(cands []ChainCandidate) map[string]ChainDemandEntry {
	picked := map[string]ChainDemandEntry{}
	gains := map[string]float64{}
	n := 0
	for _, c := range cands {
		if c.ComposableNow || c.WeakestLead == "" || c.WeakestRole != "weakest-link" {
			continue
		}
		id := leadRoutingIdentity(c.WeakestLead)
		if _, dup := picked[id]; dup {
			continue // the highest-EV chain naming this weak link already claimed it
		}
		if n >= ChainDemandTopN {
			break
		}
		n++
		gains[id] = c.WeakestGain
		picked[id] = ChainDemandEntry{Identity: id, LeadKey: c.WeakestLead, ChainID: c.ID, EV: math.Round(c.EV*1000) / 1000, Role: c.WeakestRole}
	}
	maxGain := 0.0
	for _, g := range gains {
		maxGain = math.Max(maxGain, g)
	}
	for id, e := range picked {
		e.Bonus = 1
		if maxGain > 0 {
			e.Bonus = max(1, int(math.Round(float64(ChainDemandBonusCap)*gains[id]/maxGain)))
		}
		picked[id] = e
	}
	return picked
}

// ApplyChainDemand rewrites the ChainDemand* fields from plan: rows named by the plan (and open) get
// the bonus; every other row is CLEARED, so a vanished chain stops steering on the next pass. The
// updated time moves only when the stamped values change. Returns (set, cleared) row counts.
func ApplyChainDemand(plan map[string]ChainDemandEntry, nowUnix int64, dryRun bool) (set, cleared int) {
	withEscalationLock(func() {
		m := readEscalations()
		changed := false
		for k, e := range m {
			want, ok := plan[leadRoutingIdentity(e.LeadKey)]
			next := e
			if ok && e.Status == StatusOpen {
				next.ChainDemandID, next.ChainDemandEV, next.ChainDemandRole, next.ChainDemandBonus = want.ChainID, want.EV, want.Role, want.Bonus
				if next.ChainDemandUnix == 0 || next.ChainDemandID != e.ChainDemandID || next.ChainDemandEV != e.ChainDemandEV || next.ChainDemandBonus != e.ChainDemandBonus {
					next.ChainDemandUnix = nowUnix
				}
			} else {
				next.ChainDemandID, next.ChainDemandEV, next.ChainDemandRole, next.ChainDemandBonus, next.ChainDemandUnix = "", 0, "", 0, 0
			}
			if next == e {
				continue
			}
			if next.ChainDemandBonus > 0 {
				set++
			} else {
				cleared++
			}
			m[k] = next
			changed = true
		}
		if changed && !dryRun {
			writeEscalations(m)
		}
	})
	return set, cleared
}

// ChainRefresh is one full recompute over the current escalation ledger.
type ChainRefresh struct {
	Probabilities ChainProbabilities          `json:"probabilities"`
	Pool          int                         `json:"pool_nodes"`
	Typed         int                         `json:"typed_nodes"`
	Excluded      map[string]int              `json:"excluded"`
	Submitted     int                         `json:"submitted_nodes"`
	Candidates    []ChainCandidate            `json:"candidates"`
	Gaps          []ChainGap                  `json:"gaps"`
	Demand        map[string]ChainDemandEntry `json:"demand"`
	DemandSet     int                         `json:"demand_rows_set"`
	DemandCleared int                         `json:"demand_rows_cleared"`
}

// RefreshChainCandidates reads the CURRENT escalation rows (no cached snapshot), recomputes
// candidates, gaps and the demand plan, and (unless dryRun) restamps the demand bonuses.
func RefreshChainCandidates(exclude ChainExcluder, nowUnix int64, dryRun bool) ChainRefresh {
	var rows []Escalation
	withEscalationLock(func() {
		for _, e := range readEscalations() {
			rows = append(rows, e)
		}
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].LeadKey < rows[j].LeadKey })
	probs := ChainHistory(rows)
	pool := ChainNodePool(rows, exclude)
	r := ChainRefresh{Probabilities: probs, Pool: len(pool), Excluded: map[string]int{}}
	for _, n := range pool {
		if n.typed() {
			r.Typed++
		}
		if n.Excluded != "" {
			r.Excluded[n.Excluded]++
		} else if n.typed() && n.LinkSource == ChainLinkSourceSubmitted {
			r.Submitted++
		}
	}
	r.Candidates = ChainCandidates(pool, probs)
	r.Gaps = ChainGaps(pool, probs)
	r.Demand = ChainDemandPlan(r.Candidates)
	r.DemandSet, r.DemandCleared = ApplyChainDemand(r.Demand, nowUnix, dryRun)
	return r
}
