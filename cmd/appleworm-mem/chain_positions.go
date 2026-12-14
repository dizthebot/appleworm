package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/ips"
)

// Capability-composed chains: a bridge A -> B exists only when the TYPED position A grants satisfies
// the TYPED position B requires, both rows are at least primitive-deep, and chaining ADDS privilege
// (the span class outranks either link alone). Nothing here reads prose; the position enum and its
// lattice live in internal/huntstrategy/learning/position.go.

const chainBridgeStatusRetired = "retired-non-composable"

// Typed retire reasons (chainBridge.RetireReason), in the order the composer checks them.
const (
	chainRetireUnknownPosition = "unknown-position"
	chainRetireSameComponent   = "same-component"
	chainRetireStageTooShallow = "stage-too-shallow"
	chainRetireNotComposable   = "not-composable"
	chainRetireNoPrivGain      = "no-privilege-gain"
)

// chainBridgeRetireReasons is the closed list of retire reasons, for exports and tests.
func chainBridgeRetireReasons() []string {
	return []string{chainRetireUnknownPosition, chainRetireSameComponent, chainRetireStageTooShallow, chainRetireNotComposable, chainRetireNoPrivGain}
}

// Score weights: the span's tier rank dominates, stage depth adds, a weakly evidenced handoff costs.
const (
	chainBridgeSpanWeight      = 20
	chainBridgeStageWeight     = 3
	chainBridgeWeakRungPenalty = 20
)

// chainBridgeVerdict is the composer's decision for one ordered pair. Reason is "" when composable.
type chainBridgeVerdict struct {
	Reason string
	Span   learning.ImpactClass
	Score  int
}

func chainNodeSelfSpan(n chainNode) learning.ImpactClass {
	return learning.ChainImpactClass(n.Requires, n.Grants)
}

func chainNodeLinkDepth(n chainNode) bool {
	return learning.StageIsLinkDepth(learning.Stage(strings.TrimSpace(n.LinkStage)))
}

func chainNodePositionsKnown(n chainNode) bool { return n.Requires.Known() && n.Grants.Known() }

func chainNodeSameComponent(a, b chainNode) bool {
	if ida := learning.LeadRoutingIdentity(a.LeadKey); ida != "" && ida == learning.LeadRoutingIdentity(b.LeadKey) {
		return true
	}
	return chainBridgeNodesSameEndpoint(a, b)
}

// chainBridgeCompose is THE bridge rule. It replaces the old keyword scorers.
func chainBridgeCompose(source, sink chainNode) chainBridgeVerdict {
	if chainNodeIsChainBridgePseudoComponent(source) || chainNodeIsChainBridgePseudoComponent(sink) {
		return chainBridgeVerdict{Reason: chainRetireNotComposable}
	}
	if !chainNodePositionsKnown(source) || !chainNodePositionsKnown(sink) {
		return chainBridgeVerdict{Reason: chainRetireUnknownPosition}
	}
	if chainNodeSameComponent(source, sink) {
		return chainBridgeVerdict{Reason: chainRetireSameComponent}
	}
	if !chainNodeLinkDepth(source) || !chainNodeLinkDepth(sink) {
		return chainBridgeVerdict{Reason: chainRetireStageTooShallow}
	}
	if !learning.PositionSatisfies(source.Grants, sink.Requires) {
		return chainBridgeVerdict{Reason: chainRetireNotComposable}
	}
	span := learning.ChainImpactClass(source.Requires, sink.Grants)
	alone := max(chainNodeSelfSpan(source).Rank(), chainNodeSelfSpan(sink).Rank())
	if span.Rank() <= alone {
		return chainBridgeVerdict{Reason: chainRetireNoPrivGain, Span: span}
	}
	score := span.Rank()*chainBridgeSpanWeight +
		(learning.ImpactStageRank(learning.Stage(source.LinkStage))+learning.ImpactStageRank(learning.Stage(sink.LinkStage)))*chainBridgeStageWeight
	if learning.GrantRungBelowArbitraryWrite(source.GrantRung) {
		score -= chainBridgeWeakRungPenalty
	}
	return chainBridgeVerdict{Span: span, Score: score}
}

// chainBridgeJunctionText derives the bridge's boundary/hypothesis/artifact/reject text from the typed
// positions. No component-name or prose heuristics.
func chainBridgeJunctionText(source, sink chainNode, span learning.ImpactClass) (boundary, hypothesis, requiredArtifact, rejectIf string) {
	rung := strings.TrimSpace(source.GrantRung)
	if rung == "" {
		rung = "unproven"
	}
	a, b := chainBridgeEndpointLabel(source), chainBridgeEndpointLabel(sink)
	boundary = fmt.Sprintf("%s -> %s -> %s", source.Requires, source.Grants, sink.Grants)
	hypothesis = fmt.Sprintf("Junction: from %s's granted position %s (rung %s), trigger %s (requires %s) in ONE run; the artifact must show %s's victim fault/readback reached from %s's grant.",
		a, source.Grants, rung, b, sink.Requires, b, a)
	requiredArtifact = fmt.Sprintf("one-run artifact: %s's distinct-victim crash IPS/panic/log/readback produced while the harness holds only %s's granted position %s; span %s (%s -> %s); a return code alone is invalid",
		b, a, source.Grants, firstNonEmptyString(string(span), "unclassified"), source.Requires, sink.Grants)
	rejectIf = fmt.Sprintf("%s fired from the harness's own uid/process, %s's grant simulated, or %s triggered from a weaker position than %s", b, a, b, source.Grants)
	return
}

// chainBridgeEndpointNode resolves a bridge endpoint key to its graph node: exact LeadKey first, then
// routing identity (preferring a typed twin).
func chainBridgeEndpointNode(nodes []chainNode, key string) (chainNode, bool) {
	key = strings.TrimSpace(key)
	for _, n := range nodes {
		if strings.EqualFold(strings.TrimSpace(n.LeadKey), key) {
			return n, true
		}
	}
	id := learning.LeadRoutingIdentity(key)
	if id == "" {
		return chainNode{}, false
	}
	var first *chainNode
	for i := range nodes {
		if learning.LeadRoutingIdentity(nodes[i].LeadKey) != id {
			continue
		}
		if chainNodePositionsKnown(nodes[i]) {
			return nodes[i], true
		}
		if first == nil {
			first = &nodes[i]
		}
	}
	if first != nil {
		return *first, true
	}
	return chainNode{}, false
}

// chainBridgeRetireReason re-checks one bridge against the CURRENT rule; "" means it still composes.
func chainBridgeRetireReason(bridge chainBridge, nodes []chainNode) string {
	source, okS := chainBridgeEndpointNode(nodes, bridge.SourceLeadKey)
	sink, okK := chainBridgeEndpointNode(nodes, bridge.SinkLeadKey)
	if !okS || !okK {
		return chainRetireUnknownPosition
	}
	return chainBridgeCompose(source, sink).Reason
}

// reconcileChainBridges retires every OPEN bridge that fails the composition rule. Idempotent; never
// deletes a row; only status "open" is ever producing, so retired rows yield nothing.
func reconcileChainBridges(graph *chainGraph) int {
	if graph == nil {
		return 0
	}
	now := time.Now().UTC().Format(time.RFC3339)
	changed := 0
	for i := range graph.Bridges {
		b := &graph.Bridges[i]
		if strings.ToLower(strings.TrimSpace(b.Status)) != "open" {
			continue
		}
		if reason := chainBridgeRetireReason(*b, graph.Nodes); reason != "" {
			b.Status = chainBridgeStatusRetired
			b.RetireReason = reason
			b.UpdatedAt = now
			changed++
		}
	}
	return changed
}

// applyChainNodePositions copies the typed positions (and the escalation stage that gates link depth)
// from each node's escalation row, matched by routing identity. A node with no escalation row keeps
// whatever it has.
func applyChainNodePositions(graph *chainGraph, index map[string]learning.PositionRow) int {
	changed := 0
	for i := range graph.Nodes {
		row, ok := index[learning.LeadRoutingIdentity(graph.Nodes[i].LeadKey)]
		if !ok {
			continue
		}
		n := &graph.Nodes[i]
		if n.Requires != row.Requires || n.Grants != row.Grants || n.GrantRung != row.GrantRung || n.LinkStage != string(row.Stage) {
			n.Requires, n.Grants, n.GrantRung, n.LinkStage = row.Requires, row.Grants, row.GrantRung, string(row.Stage)
			changed++
		}
	}
	return changed
}

// dedupeChainRowsByRoutingIdentity collapses chain-upgrade rows that name the same lead through
// different routing prefixes ("leak|lead:leak|lead:X", "leak|lead:X", "leak|lead:yield:X", "X"),
// keeping the deepest escalation stage and then the freshest evidence. Original order is preserved.
func dedupeChainRowsByRoutingIdentity(rows []chainComposition) []chainComposition {
	best := map[string]int{}
	for i, r := range rows {
		id := learning.LeadRoutingIdentity(r.LeadKey)
		if id == "" {
			continue
		}
		j, ok := best[id]
		if !ok || chainRowBetter(r, rows[j]) {
			best[id] = i
		}
	}
	out := make([]chainComposition, 0, len(rows))
	for i, r := range rows {
		if id := learning.LeadRoutingIdentity(r.LeadKey); id != "" && best[id] != i {
			continue
		}
		out = append(out, r)
	}
	return out
}

func chainRowBetter(a, b chainComposition) bool {
	if a.linkStageRank != b.linkStageRank {
		return a.linkStageRank > b.linkStageRank
	}
	if a.evidenceUnix != b.evidenceUnix {
		return a.evidenceUnix > b.evidenceUnix
	}
	return a.LeadKey < b.LeadKey
}

// validateObservePositionFlags checks the observe -requires/-grants/-grant-rung values against the
// closed vocabularies; "" = valid.
func validateObservePositionFlags(requires, grants, rung string) string {
	for _, f := range []struct{ name, val string }{{"-requires", requires}, {"-grants", grants}} {
		if strings.TrimSpace(f.val) == "" {
			continue
		}
		if p, ok := learning.ParsePosition(f.val); !ok || p == learning.PositionUnknown {
			return fmt.Sprintf("invalid %s %q (want one of %s)", f.name, f.val, strings.Join(chainPositionNames(false), "|"))
		}
	}
	if strings.TrimSpace(rung) != "" && learning.NormalizeGrantRung(rung) == "" {
		return fmt.Sprintf("invalid -grant-rung %q (want one of %s)", rung, strings.Join(ips.RungLadder(), "|"))
	}
	return ""
}

// validateObserveCapabilityFlags checks observe -grant-capability/-requires-capability against the closed
// capability vocabulary; "" valid, "unknown" is accepted as an explicit non-answer.
func validateObserveCapabilityFlags(grant, requires string) string {
	for _, f := range []struct{ name, val string }{{"-grant-capability", grant}, {"-requires-capability", requires}} {
		if strings.TrimSpace(f.val) == "" {
			continue
		}
		if _, ok := learning.ParseCapability(f.val); !ok {
			return fmt.Sprintf("invalid %s %q (want one of %s)", f.name, f.val, learning.CapabilityVocabulary())
		}
	}
	return ""
}

// validateObserveRedTeamFlags checks the red-team modifier flags against their closed vocabularies; ""
// is valid (untyped = unknown) and "unknown" is accepted as an explicit non-answer.
func validateObserveRedTeamFlags(interaction, config, visible, delivery, sip, mitigation string) string {
	for _, f := range []struct {
		name, val, vocab string
		ok               func(string) bool
	}{
		{"-interaction", interaction, learning.InteractionVocabulary(), func(s string) bool { _, ok := learning.ParseInteraction(s); return ok }},
		{"-default-config", config, learning.DefaultConfigVocabulary(), func(s string) bool { _, ok := learning.ParseDefaultConfig(s); return ok }},
		{"-user-visible", visible, learning.UserVisibleVocabulary(), func(s string) bool { _, ok := learning.ParseUserVisible(s); return ok }},
		{"-delivery", delivery, learning.DeliveryVocabulary(), func(s string) bool { _, ok := learning.ParseDelivery(s); return ok }},
		{"-sip-state", sip, learning.SIPStateVocabulary(), func(s string) bool { _, ok := learning.ParseSIPState(s); return ok }},
		{"-mitigation", mitigation, learning.MitigationVocabulary(), func(s string) bool { _, ok := learning.ParseMitigation(s); return ok }},
	} {
		if strings.TrimSpace(f.val) != "" && !f.ok(f.val) {
			return fmt.Sprintf("invalid %s %q (want one of %s)", f.name, f.val, f.vocab)
		}
	}
	return ""
}

func chainPositionNames(includeUnknown bool) []string {
	var out []string
	for _, p := range learning.Positions() {
		if p == learning.PositionUnknown && !includeUnknown {
			continue
		}
		out = append(out, string(p))
	}
	return out
}

type chainPositionsExport struct {
	Positions   []string            `json:"positions"`
	Satisfies   map[string][]string `json:"satisfies"`
	Rungs       []string            `json:"rungs"`
	Provenance  []string            `json:"provenance"`
	ChainImpact []chainImpactEntry  `json:"chain_impact"`
	RetireCodes []string            `json:"retire_reasons"`
}

type chainImpactEntry struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Class string `json:"class"`
}

// chainPositionsExportData is generated from the single definitions so JS reads JSON, never a copy.
func chainPositionsExportData() chainPositionsExport {
	exp := chainPositionsExport{
		Positions:   chainPositionNames(true),
		Satisfies:   map[string][]string{},
		Rungs:       ips.RungLadder(),
		Provenance:  []string{learning.PositionProvenanceHunter, learning.PositionProvenanceBackfillV1},
		RetireCodes: chainBridgeRetireReasons(),
	}
	for _, g := range learning.Positions() {
		var sat []string
		for _, r := range learning.PositionSatisfiedBy(g) {
			sat = append(sat, string(r))
		}
		exp.Satisfies[string(g)] = sat
		for _, e := range learning.Positions() {
			if c := learning.ChainImpactClass(g, e); c != "" {
				exp.ChainImpact = append(exp.ChainImpact, chainImpactEntry{Start: string(g), End: string(e), Class: string(c)})
			}
		}
	}
	return exp
}

func cmdChainPositions(args []string) {
	fs := flag.NewFlagSet("chain positions", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the position enum, dominance lattice, rung ladder and chain-impact table as JSON")
	_ = fs.Parse(args)
	exp := chainPositionsExportData()
	if *jsonOut {
		emitJSON(exp)
		return
	}
	fmt.Println("positions:", strings.Join(exp.Positions, " "))
	for _, p := range exp.Positions {
		fmt.Printf("  %s satisfies: %s\n", p, strings.Join(exp.Satisfies[p], " "))
	}
}

func cmdChainPositionsBackfill(args []string) {
	fs := flag.NewFlagSet("chain positions-backfill", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "report counts without writing the escalation ledger")
	_ = fs.Parse(args)
	rep := learning.BackfillEscalationPositions(*dry)
	fmt.Printf("positions-backfill: examined=%d filled=%d unknown=%d skipped-hunter=%d dry-run=%v\n", rep.Examined, rep.Filled, rep.Unknown, rep.SkippedHunter, *dry)
}

func cmdChainBridgesReconcile(args []string) {
	fs := flag.NewFlagSet("chain bridges-reconcile", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "report without persisting")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	type row struct {
		Bridge string `json:"bridge"`
		Source string `json:"source"`
		Sink   string `json:"sink"`
		Reason string `json:"retire_reason"`
	}
	graph := loadChainGraph()
	applyChainNodePositions(&graph, learning.EscalationPositionIndex())
	var rows []row
	counts := map[string]int{}
	for _, b := range graph.Bridges {
		if strings.ToLower(strings.TrimSpace(b.Status)) != "open" {
			continue
		}
		if reason := chainBridgeRetireReason(b, graph.Nodes); reason != "" {
			rows = append(rows, row{b.BridgeKey, b.SourceLeadKey, b.SinkLeadKey, reason})
			counts[reason]++
		}
	}
	if !*dry {
		mutateChainGraphCount(func(g *chainGraph) int {
			n := applyChainNodePositions(g, learning.EscalationPositionIndex())
			return n + reconcileChainBridges(g)
		})
	}
	if *jsonOut {
		emitJSON(map[string]any{"retired": rows, "by_reason": counts, "dry_run": *dry})
		return
	}
	fmt.Printf("bridges-reconcile: retired=%d dry-run=%v by-reason=%v\n", len(rows), *dry, counts)
	for _, r := range rows {
		fmt.Printf("  %s %s -> %s\n", r.Reason, r.Source, r.Sink)
	}
	_ = os.Stdout
}

// dedupeChainNodesByRoutingIdentity keeps one node per lead (routing prefixes stripped) among those
// keep() admits: the deepest escalation stage, then the freshest, then the smaller key. Order of the
// winners follows their first appearance in nodes.
func dedupeChainNodesByRoutingIdentity(nodes []chainNode, keep func(chainNode) bool) []chainNode {
	best := map[string]int{}
	for i, n := range nodes {
		if !keep(n) {
			continue
		}
		id := learning.LeadRoutingIdentity(n.LeadKey)
		j, ok := best[id]
		if !ok || chainNodeBetter(n, nodes[j]) {
			best[id] = i
		}
	}
	var out []chainNode
	for i, n := range nodes {
		if keep(n) && best[learning.LeadRoutingIdentity(n.LeadKey)] == i {
			out = append(out, n)
		}
	}
	return out
}

func chainNodeBetter(a, b chainNode) bool {
	if ra, rb := learning.ImpactStageRank(learning.Stage(a.LinkStage)), learning.ImpactStageRank(learning.Stage(b.LinkStage)); ra != rb {
		return ra > rb
	}
	if ua, ub := chainNodeUpdatedUnix(a), chainNodeUpdatedUnix(b); ua != ub {
		return ua > ub
	}
	return a.LeadKey < b.LeadKey
}
