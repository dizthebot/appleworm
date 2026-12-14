package learning

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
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
	// ChainCapabilityLooseFactor down-weights a hop whose capability handoff is unproven (the previous
	// grant is unknown or not code-exec/equal to what the next link requires).
	ChainCapabilityLooseFactor = 0.5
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
	ChainKindCombination = "combination" // leak + write in one domain, alone or as the tail of a path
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
	// GrantCapability is what the link gives the attacker at Grants (typed field, else derived from the
	// typed grant rung, else unknown). RequiresCapability is what it needs from the previous link's
	// grant ("" for an entry position, code-exec for a local one unless typed otherwise).
	GrantCapability    Capability `json:"grant_capability,omitempty"`
	RequiresCapability Capability `json:"requires_capability,omitempty"`
	// Typed red-team facts of the row (chain_modifiers.go). Empty = unknown.
	Build         string        `json:"build,omitempty"`
	Delivery      Delivery      `json:"delivery,omitempty"`
	Interaction   Interaction   `json:"interaction,omitempty"`
	DefaultConfig DefaultConfig `json:"default_config,omitempty"`
	UserVisible   UserVisible   `json:"user_visible,omitempty"`
	SIPState      SIPState      `json:"sip_state,omitempty"`
	Mitigation    Mitigation    `json:"mitigation,omitempty"`
	// Pivot is set on a delivery-pivot VARIANT of a row (pivot.go pivotVariants): the same row with its
	// effective requires lowered to the pivot's From position.
	Pivot *PivotUse `json:"pivot,omitempty"`
	// Members/parts are set only on a COMBINATION node: two same-domain rows (an info-leak and a write)
	// composed into one arbitrary R/W node. The member rows stay in the pool on their own.
	Members []string    `json:"members,omitempty"`
	parts   []ChainNode `json:"-"`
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
			LinkSource:         ChainLinkSourceEscalation,
			GrantCapability:    ResolveGrantCapability(e.GrantCapability, e.GrantRung),
			RequiresCapability: ResolveRequiresCapability(e.RequiresCapability, e.Requires),
			Build:              e.Build, Delivery: NormalizeDelivery(e.Delivery), Interaction: NormalizeInteraction(e.Interaction),
			DefaultConfig: NormalizeDefaultConfig(e.DefaultConfig), UserVisible: NormalizeUserVisible(e.UserVisible),
			SIPState: NormalizeSIPState(e.SIPState), Mitigation: NormalizeMitigation(e.Mitigation)}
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
	// ConversionP / CombinationP are the per-hop-kind completion rates (shared Beta prior per kind,
	// updated by the observed escalation history).
	ConversionP  float64 `json:"conversion_p"`
	CombinationP float64 `json:"combination_p"`
}

// Hop kinds of a chain path, defined ONCE. A later `pivot` kind (delivery/capability pivots from a typed
// catalog) is one more constant here plus one prior below; the composer core iterates ChainHopKinds.
const (
	ChainHopLink        = "link"        // one escalation row
	ChainHopConversion  = "conversion"  // the same node, raise its rung (mem-write -> pc-control/code-exec)
	ChainHopCombination = "combination" // two same-domain rows combine (kernel write + kernel info-leak -> arbitrary R/W)
	ChainHopPivot       = "pivot"       // a catalog pivot (delivery / capability) the chain rests on; Beta prior until verified
)

// ChainHopKinds lists every hop kind in a stable order.
func ChainHopKinds() []string {
	return []string{ChainHopLink, ChainHopConversion, ChainHopCombination, ChainHopPivot}
}

// chainHopPriors are PRIORS, not measurements: the Beta(alpha, beta) every hop kind starts from before
// any history exists. A conversion to pc-control/code-exec (PAC in the kernel) is hard; combining a
// leak with a write in one domain is mostly engineering. Each is updated by observed outcomes of that
// hop kind (chainHopHistory), so the numbers move as the ledger fills. A link hop is priced by stage.
var chainHopPriors = map[string]struct{ Alpha, Beta float64 }{
	ChainHopConversion:  {1, 3},
	ChainHopCombination: {2, 1},
	ChainHopPivot:       {1, 2}, // an unverified by-design pivot is more likely to need a precondition than not
}

func chainHopRate(kind string, k, n int) float64 {
	pr := chainHopPriors[kind]
	return math.Max(ChainProbFloor, (pr.Alpha+float64(k))/(pr.Alpha+pr.Beta+float64(n)))
}

func (p ChainProbabilities) conversionP() float64 {
	if p.ConversionP > 0 {
		return p.ConversionP
	}
	return chainHopRate(ChainHopConversion, 0, 0)
}

func (p ChainProbabilities) combinationP() float64 {
	if p.CombinationP > 0 {
		return p.CombinationP
	}
	return chainHopRate(ChainHopCombination, 0, 0)
}

// chainHopHistory derives the observed (successes, trials) per hop kind from the typed rungs: a
// conversion trial is any identity with a rated rung, a success one at pc-control or above; a
// combination trial is a domain (requires>grants) holding both a leak row and a write row, a success one
// where some row there reached pc-control or above.
func chainHopHistory(rows []Escalation) (convK, convN, combK, combN int) {
	pc := ips.RungRank(ips.RungPCControl)
	best := map[string]int{}
	type dom struct {
		leak, write bool
		top         int
	}
	domains := map[string]*dom{}
	for _, e := range rows {
		id := leadRoutingIdentity(e.LeadKey)
		rk := ips.RungRank(e.GrantRung)
		if id == "" || rk == 0 {
			continue
		}
		if rk > best[id] {
			best[id] = rk
		}
		if e.Requires.Known() && e.Grants.Known() {
			key := string(e.Requires) + ">" + string(e.Grants)
			d := domains[key]
			if d == nil {
				d = &dom{}
				domains[key] = d
			}
			d.leak = d.leak || NormalizeGrantRung(e.GrantRung) == ips.RungArbitraryRead
			d.write = d.write || isWriteRung(NormalizeGrantRung(e.GrantRung))
			d.top = max(d.top, rk)
		}
	}
	for _, rk := range best {
		convN++
		if rk >= pc {
			convK++
		}
	}
	for _, d := range domains {
		if d.leak && d.write {
			combN++
			if d.top >= pc {
				combK++
			}
		}
	}
	return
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
	convK, convN, combK, combN := chainHopHistory(rows)
	return ChainProbabilities{
		Rows:                len(maxRank),
		BoundaryToPrimitive: laplace(atLeast[1], atLeast[0]),
		PrimitiveToArtifact: laplace(atLeast[2], atLeast[1]),
		ConversionP:         chainHopRate(ChainHopConversion, convK, convN),
		CombinationP:        chainHopRate(ChainHopCombination, combK, combN),
	}
}

func r0(e Escalation) int { return ImpactStageRank(e.Stage) }

// Link is the completion probability of a link currently at stage s: 1 once at artifact depth or
// deeper (or a submitted finding), else the product of the remaining conversion rates.
func (p ChainProbabilities) Link(n ChainNode) float64 {
	if len(n.parts) > 0 {
		prod := 1.0
		for _, part := range n.parts {
			prod *= p.Link(part)
		}
		return prod
	}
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
	if len(n.parts) > 0 {
		for _, part := range n.parts {
			if !linkComplete(part) {
				return false
			}
		}
		return true
	}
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

// Conversion kinds.
const (
	ChainConversionCapability = "capability"
	ChainConversionRung       = "rung"
	ChainConversionPartner    = "partner" // a gap row only: the same-domain row a lone write/leak lacks
)

// ChainConversion is one typed step that turns a loose or rung-capped chain into a strict one.
type ChainConversion struct {
	Kind     string   `json:"kind"`
	Lead     string   `json:"lead"` // the link to drive
	From     string   `json:"from"` // current capability / rung ("unknown", "unrated" when untyped)
	To       string   `json:"to"`
	Position Position `json:"position"`
	Action   string   `json:"action"`
}

// ChainHop is one typed hop of a candidate with its verdict: proven | open | needs-verification | pending.
type ChainHop struct {
	Kind    string   `json:"kind"`
	Leads   []string `json:"leads"`
	Verdict string   `json:"verdict"`
	P       float64  `json:"p"`
	// RedTeam is "pass" when every per-hop check passes, else "needs"; Needs lists each failing check with
	// its concrete next action (chain_impact.go HopRedTeam).
	RedTeam string    `json:"red_team,omitempty"`
	Needs   []HopNeed `json:"needs,omitempty"`
}

// ChainCandidate is one type-compatible chain (or leak+write rung upgrade).
type ChainCandidate struct {
	ID    string      `json:"id"`
	Kind  string      `json:"kind"`
	Links []ChainLink `json:"links"`
	Start Position    `json:"start"`
	End   Position    `json:"end"`
	// Impact is the class reached if every hop completes; ProvenImpact is what the typed evidence proves
	// today (ChainRungCappedImpact). EV prices the FULL reachable class times the product of every hop's
	// completion probability, so a write-only chain keeps its full ranking discounted by the honest
	// conversion probability.
	Impact       ImpactClass `json:"impact_class"`
	ProvenImpact ImpactClass `json:"proven_impact_class,omitempty"`
	Tier         string      `json:"tier"`        // priced from the chain as typed (no conversion hop assumed)
	ProvenTier   string      `json:"proven_tier"` // only hops that pass EVERY red-team check (the honest headline)
	ProvenRank   int         `json:"proven_rank"`
	// PotentialTier assumes every hop and conversion completes (code exec at the end position).
	// proven_tier <= tier <= potential_tier. Objective is the potential objective; every tier is priced
	// through ChainImpact (objective x start x worst-hop interaction/config/visibility).
	PotentialTier   string          `json:"potential_tier"`
	Objective       ImpactObjective `json:"objective,omitempty"`
	ProvenObjective ImpactObjective `json:"proven_objective,omitempty"`
	Interaction     Interaction     `json:"interaction"`
	DefaultConfig   DefaultConfig   `json:"default_config"`
	UserVisible     UserVisible     `json:"user_visible"`
	// Needs are the distinct failing per-hop checks (needs:<check>), hop order.
	Needs       []string `json:"needs,omitempty"`
	PivotIDs    []string `json:"pivots,omitempty"`
	redNeeds    []HopNeed
	RungCapped  bool       `json:"rung_capped,omitempty"`
	Route       string     `json:"route,omitempty"` // which route set EV: conversion | data-only
	PotentialEV float64    `json:"potential_ev"`
	Hops        []ChainHop `json:"hops"`
	EV          float64    `json:"ev"`
	// Conversions are the typed rung/capability conversions that would make a loose or capped chain strict.
	Conversions   []ChainConversion `json:"conversions,omitempty"`
	leaves        []ChainLink
	ProbProduct   float64 `json:"prob_product"`
	ComposableNow bool    `json:"composable_now"`
	// ComposableOpen: composable AND every link is an open row or a submitted finding (no walled/held link).
	ComposableOpen       bool    `json:"composable_open"`
	NeedsHopVerification bool    `json:"needs_hop_verification,omitempty"`
	WeakestLead          string  `json:"weakest_lead,omitempty"`
	WeakestRole          string  `json:"weakest_role,omitempty"`
	WeakestGain          float64 `json:"weakest_gain,omitempty"`
	NextAction           string  `json:"next_action,omitempty"`
}

func chainSameComponent(a, b ChainNode) bool {
	if len(a.parts) > 0 || len(b.parts) > 0 {
		for _, pa := range chainLeaves(a) {
			for _, pb := range chainLeaves(b) {
				if chainSameComponent(pa, pb) {
					return true
				}
			}
		}
		return false
	}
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

// chainLinkSkippable reports an intermediate link that adds nothing: the NEXT link's requirement is
// already met by the position the attacker holds after the link before it (or at the very start).
func chainLinkSkippable(first, prev, next ChainNode) bool {
	return PositionSatisfies(prev.Grants, next.Requires) || PositionSatisfies(first.Requires, next.Requires)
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
			if len(path) >= 2 && chainLinkSkippable(path[0], path[len(path)-2], b) {
				continue // minimal paths only: `last` is skippable, the shorter chain already exists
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

// ChainRungCappedImpact is what the typed evidence PROVES for a chain ending in a link with this rung
// (the honest headline); the chain's full reachable class is priced separately and only discounted by
// the conversion probability. Only pc-control or code-exec at the end proves the full class. Below
// that, for a kernel end: arbitrary R/W (rw: a combination of a leak and a write, or any link that
// already reads and writes) is the data-only route to root, so it proves kernel-lpe WITHOUT a PAC
// bypass; a lone write or read proves only root-privesc. Elsewhere a sandbox-escape ending at root
// proves root-privesc. Where no lower existing class (impact_class.go) fits, the chain is priced one
// rank below the potential class and carries no class name. Returns (class, rank, capped), capped
// meaning a conversion hop to pc-control/code-exec is still owed to reach the full class.
func ChainRungCappedImpact(potential ImpactClass, end Position, rung string, rw bool) (ImpactClass, int, bool) {
	if ips.RungRank(rung) >= ips.RungRank(ips.RungPCControl) {
		return potential, potential.Rank(), false
	}
	switch {
	case end == PositionKernel && (potential == ImpactKernelRCEPAC || potential == ImpactZeroClickRCE || potential == ImpactKernelLPE):
		if !rw {
			return ImpactRootPrivesc, ImpactRootPrivesc.Rank(), true
		}
		return ImpactKernelLPE, ImpactKernelLPE.Rank(), potential != ImpactKernelLPE
	case potential == ImpactSandboxEscape && (end == PositionRoot || end == PositionRootSIPProtected):
		return ImpactRootPrivesc, ImpactRootPrivesc.Rank(), true
	}
	return "", max(0, potential.Rank()-1), potential.Rank() > 0
}

// ChainRankTier is the Gate-1 tier letter of a payout rank ("" below B).
func ChainRankTier(rank int) string {
	switch {
	case rank >= 6:
		return "S"
	case rank >= 4:
		return "A"
	case rank >= 2:
		return "B"
	}
	return ""
}

func capLabel(c Capability) string {
	if c == "" {
		return string(CapabilityUnknown)
	}
	return string(c)
}

// chainLeaves expands a combination node into its member rows (the units a hunter can drive).
func chainLeaves(n ChainNode) []ChainNode {
	if len(n.parts) > 0 {
		return n.parts
	}
	return []ChainNode{n}
}

func chainHasCombination(links []ChainNode) bool {
	for _, l := range links {
		if len(l.parts) > 0 {
			return true
		}
	}
	return false
}

func buildCandidate(kind string, links []ChainNode, impact ImpactClass, probs ChainProbabilities) ChainCandidate {
	return buildCandidateCtx(kind, links, impact, probs, ChainContext{})
}

func buildCandidateCtx(kind string, links []ChainNode, impact ImpactClass, probs ChainProbabilities, ctx ChainContext) ChainCandidate {
	c := ChainCandidate{ID: chainID(links), Kind: kind, Impact: impact, ProbProduct: 1}
	c.Start, c.End = chainPathPositions(links)
	final := links[len(links)-1]
	rw := len(final.parts) > 0
	_, _, c.RungCapped = ChainRungCappedImpact(impact, c.End, final.GrantRung, rw)
	var hops, typedHops []ImpactHop
	var hopPass []bool
	typedBlocked := false
	needSeen := map[string]bool{}
	addNeed := func(need HopNeed) {
		c.redNeeds = append(c.redNeeds, need)
		if !needSeen[need.Need] {
			needSeen[need.Need] = true
			c.Needs = append(c.Needs, need.Need)
		}
	}
	combinationP := probs.combinationP()
	if ctx.pivotStatus(PivotComboLeakWrite) == PivotProven {
		combinationP = 1
	}
	factor, combP := 1.0, 1.0
	allComplete, loose := true, false
	for i, l := range links {
		cl := ChainLink{ChainNode: l, P: probs.Link(l), Complete: linkComplete(l)}
		c.Links = append(c.Links, cl)
		c.ProbProduct *= cl.P
		if !cl.Complete {
			allComplete = false
		}
		verdict := "open"
		if cl.Complete {
			verdict = "proven"
		}
		if i > 0 {
			prev := links[i-1]
			if chainHopMismatch(prev, l) {
				c.NeedsHopVerification = true
				factor *= ChainHopMismatchFactor
				verdict = "needs-verification"
			}
			if !CapabilityCompatible(prev.GrantCapability, l.RequiresCapability) {
				cp := ctx.capabilityPivotFor(prev, l)
				if cp != nil && ctx.pivotStatus(cp.ID) == PivotProven {
					// A proven capability pivot is a state-changing hop: the attacker now holds the converted capability.
					ph := ImpactHop{Requires: prev.Grants, Grants: prev.Grants, Capability: cp.ToCapability, Interaction: cp.Interaction, Config: cp.DefaultConfig, Visible: cp.UserVisible}
					hops, typedHops, hopPass = append(hops, ph), append(typedHops, ph), append(hopPass, true)
					c.PivotIDs = append(c.PivotIDs, cp.ID)
					c.Hops = append(c.Hops, ChainHop{Kind: ChainHopPivot, Leads: []string{prev.LeadKey}, Verdict: "proven", P: 1, RedTeam: "pass"})
				} else {
					loose = true
					c.NeedsHopVerification = true
					fac := ChainCapabilityLooseFactor
					if cp != nil {
						fac = ctx.pivotP()
						ph := ImpactHop{Requires: prev.Grants, Grants: prev.Grants, Capability: cp.ToCapability, Interaction: cp.Interaction, Config: cp.DefaultConfig, Visible: cp.UserVisible}
						hops, hopPass = append(hops, ph), append(hopPass, false)
						c.PivotIDs = append(c.PivotIDs, cp.ID)
						need := needOf(CheckPivot, prev.LeadKey, pivotAction(cp.ID, cp.Verify))
						addNeed(need)
						c.Hops = append(c.Hops, ChainHop{Kind: ChainHopPivot, Leads: []string{prev.LeadKey}, Verdict: "needs-verification", P: fac, RedTeam: "needs", Needs: []HopNeed{need}})
					}
					factor *= fac
					verdict = "needs-verification"
					c.Conversions = append(c.Conversions, ChainConversion{
						Kind: ChainConversionCapability, Lead: chainLeaves(prev)[len(chainLeaves(prev))-1].LeadKey, From: capLabel(prev.GrantCapability),
						To: string(l.RequiresCapability), Position: prev.Grants,
						Action: fmt.Sprintf("convert %s@%s to %s@%s (drive %s)", capLabel(prev.GrantCapability), prev.Grants, l.RequiresCapability, l.Requires, prev.LeadKey),
					})
				}
			}
		}
		pivotOK := true
		if l.Pivot != nil {
			c.PivotIDs = append(c.PivotIDs, l.Pivot.ID)
			if l.Pivot.Status == PivotProven {
				c.Hops = append(c.Hops, ChainHop{Kind: ChainHopPivot, Leads: []string{l.LeadKey}, Verdict: "proven", P: 1, RedTeam: "pass"})
			} else {
				pivotOK, loose, typedBlocked = false, true, true
				c.NeedsHopVerification = true
				pp := ctx.pivotP()
				factor *= pp
				need := needOf(CheckPivot, l.LeadKey, pivotAction(l.Pivot.ID, l.Pivot.Verify))
				addNeed(need)
				c.Hops = append(c.Hops, ChainHop{Kind: ChainHopPivot, Leads: []string{l.LeadKey}, Verdict: "needs-verification", P: pp, RedTeam: "needs", Needs: []HopNeed{need}})
			}
		}
		lv0 := HopRedTeam(l, ctx)
		hopPass = append(hopPass, lv0.Pass && pivotOK)
		hops = append(hops, impactHopOf(l))
		typedHops = append(typedHops, impactHopOf(l))
		for _, need := range lv0.Needs {
			addNeed(need)
		}
		for _, leaf := range chainLeaves(l) {
			lv := "open"
			if linkComplete(leaf) {
				lv = "proven"
			}
			if verdict == "needs-verification" {
				lv = verdict
			}
			lvv := HopRedTeam(leaf, ctx)
			rt := "pass"
			if !lvv.Pass {
				rt = "needs"
			}
			c.Hops = append(c.Hops, ChainHop{Kind: ChainHopLink, Leads: []string{leaf.LeadKey}, Verdict: lv, P: probs.Link(leaf), RedTeam: rt, Needs: lvv.Needs})
			c.leaves = append(c.leaves, ChainLink{ChainNode: leaf, P: probs.Link(leaf), Complete: linkComplete(leaf)})
		}
		if len(l.parts) > 0 {
			combP *= combinationP
			leads := []string{}
			for _, part := range l.parts {
				leads = append(leads, part.LeadKey)
			}
			c.Hops = append(c.Hops, ChainHop{Kind: ChainHopCombination, Leads: leads, Verdict: "pending", P: combinationP})
		}
	}
	if c.RungCapped {
		target := chainLeaves(final)[len(chainLeaves(final))-1] // the write row for a combination
		from := ips.NormalizeRung(final.GrantRung)
		if from == "" {
			from = "unrated"
		}
		c.Hops = append(c.Hops, ChainHop{Kind: ChainHopConversion, Leads: []string{target.LeadKey}, Verdict: "pending", P: probs.conversionP()})
		c.Conversions = append(c.Conversions, ChainConversion{
			Kind: ChainConversionRung, Lead: target.LeadKey, From: from, To: ips.RungPCControl + "/" + ips.RungCodeExec, Position: final.Grants,
			Action: fmt.Sprintf("drive %s from %s to %s/%s", target.LeadKey, from, ips.RungPCControl, ips.RungCodeExec),
		})
	}
	var typedImpact ChainImpactResult
	if !typedBlocked { // a chain resting on an unverified delivery pivot has no typed (as-held) price
		typedImpact = ChainImpact(c.Start, typedHops, ChainImpactOptions{})
	}
	potential := ChainImpact(c.Start, hops, ChainImpactOptions{AllowConversion: true, Assume: &EndState{Position: c.End, Capability: CapabilityCodeExec, RW: rw}})
	c.Tier, c.PotentialTier, c.Objective = typedImpact.Tier, TierMax(potential.Tier, typedImpact.Tier), potential.Objective
	c.Interaction, c.DefaultConfig, c.UserVisible = potential.Interaction, potential.DefaultConfig, potential.UserVisible
	prefix := 0
	for prefix < len(hopPass) && hopPass[prefix] {
		prefix++
	}
	proven := ChainImpact(c.Start, hops[:prefix], ChainImpactOptions{})
	c.ProvenTier, c.ProvenObjective, c.ProvenImpact, c.ProvenRank = proven.Tier, proven.Objective, proven.Class, TierRank(proven.Tier)
	hopProduct := c.ProbProduct * factor * combP
	c.ProbProduct = hopProduct
	// Route A reaches the full class through every hop, conversion included. Route B (kernel arbitrary R/W
	// only) is the data-only escalation to root: it needs no PAC bypass, so it is its own, higher-probability
	// path and never hidden behind the conversion. EV is the better of the two.
	routeA := TierValue(c.PotentialTier) * hopProduct
	c.PotentialEV = routeA
	if c.RungCapped {
		routeA *= probs.conversionP()
	}
	c.EV, c.Route = routeA, ""
	if c.RungCapped {
		c.Route = ChainHopConversion
		if rw && c.End == PositionKernel {
			dataOnly := ChainImpact(c.Start, hops, ChainImpactOptions{Assume: &EndState{Position: PositionKernel, Capability: CapabilityMemWrite, RW: true}})
			if routeB := TierValue(dataOnly.Tier) * hopProduct; routeB > routeA {
				c.EV, c.Route = routeB, "data-only"
			}
		}
	}
	// Strict only: every link proven at artifact depth or submitted, positions AND capabilities matched,
	// no conversion/combination hop left, and the final rung rated pc-control/code-exec.
	c.ComposableNow = kind == ChainKindPath && allComplete && !loose && !c.RungCapped && !chainHasCombination(links)
	c.ComposableOpen = c.ComposableNow
	for _, l := range c.Links {
		if !l.Open() && l.LinkSource != ChainLinkSourceSubmitted {
			c.ComposableOpen = false
		}
	}
	c.pickWeakest()
	return c
}

// pickWeakest chooses the incomplete link with the best value gain per remaining rung of work,
// preferring OPEN rows (steerable). Remaining work: boundary-stage rows owe two rungs, primitive one.
func (c *ChainCandidate) pickWeakest() {
	bestScore, bestOpen := -1.0, false
	for _, l := range c.leaves {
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
	if c.WeakestLead != "" {
		return
	}
	// Every link is at artifact depth. A not-yet-strict chain next owes its first failing red-team check.
	if !c.ComposableNow && len(c.redNeeds) > 0 {
		c.WeakestLead, c.WeakestRole, c.WeakestGain, c.NextAction = c.redNeeds[0].Lead, "weakest-link", c.EV, c.redNeeds[0].Need+": "+c.redNeeds[0].Action
		return
	}
	// Every link is proven: the remaining work is a typed conversion (rung first, it prices the chain).
	for _, want := range []string{ChainConversionRung, ChainConversionCapability} {
		for _, cv := range c.Conversions {
			if cv.Kind != want {
				continue
			}
			c.WeakestLead, c.WeakestRole, c.NextAction = cv.Lead, "weakest-link", cv.Action
			c.WeakestGain = c.PotentialEV - c.EV
			if want == ChainConversionCapability || c.WeakestGain <= 0 {
				c.WeakestGain = c.EV
			}
			for _, l := range c.leaves {
				if l.LeadKey == cv.Lead && !l.Open() {
					c.WeakestRole = "weakest-link-not-open"
				}
			}
			return
		}
	}
	if c.ComposableNow {
		c.NextAction = "all links proven and strictly matched: compose ONE end-to-end chained PoC run"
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
	return ChainCandidatesCtx(pool, probs, ChainContext{})
}

// ChainCandidatesCtx is ChainCandidates with the red-team context (target build) the per-hop verdicts use.
func ChainCandidatesCtx(pool []ChainNode, probs ChainProbabilities, ctx ChainContext) []ChainCandidate {
	live := chainLivePool(pool)
	nodes := append(append(append([]ChainNode(nil), live...), pivotVariants(live, ctx)...), chainCombinationNodes(live)...)
	seen := map[string]bool{}
	var all []ChainCandidate
	for _, links := range chainEnumerate(nodes, probs, ChainMaxLinks) {
		var span ImpactClass
		var ok bool
		switch {
		case len(links) >= 2:
			span, ok = chainSpanAdds(links)
		case len(links[0].parts) > 0: // a lone combination: leak + write in one domain
			span = ChainImpactClass(links[0].Requires, links[0].Grants)
			ok = span.Rank() > 0
		case links[0].Pivot != nil: // a lone row reached through a delivery pivot: the pivot must ADD privilege
			span = ChainImpactClass(links[0].Requires, links[0].Grants)
			ok = span.Rank() > ChainImpactClass(links[0].Pivot.BaseRequires, links[0].Grants).Rank()
		}
		if !ok {
			continue
		}
		kind := ChainKindPath
		if chainHasCombination(links) {
			kind = ChainKindCombination
		}
		c := buildCandidateCtx(kind, links, span, probs, ctx)
		if !seen[c.ID] {
			seen[c.ID] = true
			all = append(all, c)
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

// chainCombinationNodes composes every same-domain (info-leak, write) pair of different components into
// ONE arbitrary R/W node so a write-only OOB row is not buried: the pair is a first-class path node and
// the weakest of its two rows is steered. The member rows stay in the pool on their own.
func chainCombinationNodes(live []ChainNode) []ChainNode {
	var out []ChainNode
	for _, leak := range live {
		if leak.GrantRung != ips.RungArbitraryRead {
			continue
		}
		for _, w := range live {
			if !isWriteRung(w.GrantRung) || leak.Requires != w.Requires || leak.Grants != w.Grants || chainSameComponent(leak, w) {
				continue
			}
			stage, status, src := leak.Stage, w.Status, ChainLinkSourceEscalation
			if ImpactStageRank(w.Stage) < ImpactStageRank(stage) {
				stage = w.Stage
			}
			if leak.Status != StatusOpen && w.Status == StatusOpen {
				status = leak.Status
			}
			if leak.LinkSource == ChainLinkSourceSubmitted && w.LinkSource == ChainLinkSourceSubmitted {
				src = ChainLinkSourceSubmitted
			}
			out = append(out, ChainNode{LeadKey: leak.LeadKey + "+" + w.LeadKey, Identity: leak.Identity + "+" + w.Identity,
				Requires: w.Requires, Grants: w.Grants, GrantRung: ips.RungArbitraryWrite, Stage: stage, Status: status,
				LinkSource: src, GrantCapability: CapabilityMemWrite, RequiresCapability: w.RequiresCapability,
				Members: []string{leak.Identity, w.Identity}, parts: []ChainNode{leak, w},
				Interaction:   WorstInteraction(leak.Interaction, w.Interaction),
				DefaultConfig: WorstDefaultConfig(leak.DefaultConfig, w.DefaultConfig),
				UserVisible:   WorstUserVisible(leak.UserVisible, w.UserVisible)})
		}
	}
	return out
}

// ChainPartnerGaps names the missing same-domain partner of a lone write or leak row: a write with no
// info-leak (or a leak with no write) in its domain cannot be combined into arbitrary R/W.
func ChainPartnerGaps(pool []ChainNode, probs ChainProbabilities) []ChainGap {
	live := chainLivePool(pool)
	var out []ChainGap
	for _, n := range live {
		isLeak, isWrite := n.GrantRung == ips.RungArbitraryRead, isWriteRung(n.GrantRung)
		if !isLeak && !isWrite {
			continue
		}
		partner := false
		for _, o := range live {
			if o.Requires == n.Requires && o.Grants == n.Grants && !chainSameComponent(n, o) &&
				((isWrite && o.GrantRung == ips.RungArbitraryRead) || (isLeak && isWriteRung(o.GrantRung))) {
				partner = true
				break
			}
		}
		class := ChainImpactClass(n.Requires, n.Grants)
		if partner || class.Rank() == 0 {
			continue
		}
		need := "info-leak (arbitrary-read)"
		if isLeak {
			need = "write (arbitrary-write)"
		}
		out = append(out, ChainGap{From: n.Requires, To: n.Grants, VictimContext: n.ComponentClass, Kind: ChainConversionPartner,
			EV: float64(class.Rank()) * probs.Link(n) * probs.combinationP(), BlockedChains: 1, ExampleChain: n.Identity,
			Convert: fmt.Sprintf("need %s %s to pair with %s", n.Grants, need, n.LeadKey)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EV != out[j].EV {
			return out[i].EV > out[j].EV
		}
		return out[i].Convert < out[j].Convert
	})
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
	// Kind is "" (a missing position transition) or a typed conversion kind (capability|rung) a loose or
	// rung-capped chain still owes; Convert names it, e.g. "file-write -> code-exec @ uid501-unsandboxed".
	Kind    string `json:"kind,omitempty"`
	Convert string `json:"convert,omitempty"`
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
	return RefreshChainCandidatesCtx(exclude, ChainContext{}, nowUnix, dryRun)
}

// RefreshChainCandidatesCtx is RefreshChainCandidates with the red-team context.
func RefreshChainCandidatesCtx(exclude ChainExcluder, ctx ChainContext, nowUnix int64, dryRun bool) ChainRefresh {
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
	r.Candidates = ChainCandidatesCtx(pool, probs, ctx)
	r.Gaps = append(append(ChainGaps(pool, probs), ChainConversionGaps(r.Candidates)...), ChainPartnerGaps(pool, probs)...)
	r.Demand = ChainDemandPlan(r.Candidates)
	r.DemandSet, r.DemandCleared = ApplyChainDemand(r.Demand, nowUnix, dryRun)
	if !dryRun {
		writeChainCandidateStore(ChainCandidateStore{UpdatedUnix: nowUnix, Candidates: r.Candidates})
	}
	return r
}

// ChainConversionGaps aggregates, per typed conversion, the EV a loose or rung-capped chain would gain
// if the conversion were done (capability: the loose-hop penalty removed; rung: potential minus honest).
func ChainConversionGaps(cands []ChainCandidate) []ChainGap {
	agg := map[string]*ChainGap{}
	for _, c := range cands {
		if c.ComposableNow {
			continue
		}
		for _, cv := range c.Conversions {
			gain := c.EV // removing one loose-hop penalty doubles the EV at the default factor
			if cv.Kind == ChainConversionRung {
				gain = c.PotentialEV - c.EV
			}
			if gain <= 0 {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s|%s", cv.Kind, cv.From, cv.To, cv.Position)
			g := agg[key]
			if g == nil {
				g = &ChainGap{From: cv.Position, To: cv.Position, Kind: cv.Kind, ExampleChain: c.ID,
					Convert: fmt.Sprintf("%s -> %s @ %s", cv.From, cv.To, cv.Position)}
				agg[key] = g
			}
			g.EV += gain
			g.BlockedChains++
		}
	}
	out := make([]ChainGap, 0, len(agg))
	for _, g := range agg {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EV != out[j].EV {
			return out[i].EV > out[j].EV
		}
		return out[i].Kind+out[i].Convert < out[j].Kind+out[j].Convert
	})
	return out
}

// ChainCandidateStore is the persisted output of the last non-dry refresh. The bridge lane reads it
// (strict composable_now chains only); a dry run never writes it.
type ChainCandidateStore struct {
	UpdatedUnix int64            `json:"updated_unix"`
	Candidates  []ChainCandidate `json:"candidates"`
}

func chainCandidateStoreFile() string { return dataPath("chain_candidates.json") }

func writeChainCandidateStore(st ChainCandidateStore) {
	b, _ := json.MarshalIndent(st, "", "  ")
	_ = atomicWriteFile(chainCandidateStoreFile(), b, 0o644)
}

// LoadChainCandidateStore reads the persisted candidate list; ok=false when absent or unreadable.
func LoadChainCandidateStore() (ChainCandidateStore, bool) {
	var st ChainCandidateStore
	b, err := os.ReadFile(chainCandidateStoreFile())
	if err != nil || json.Unmarshal(b, &st) != nil {
		return ChainCandidateStore{}, false
	}
	return st, true
}
