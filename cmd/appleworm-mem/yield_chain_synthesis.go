package main

import (
	"fmt"
	"sort"
	"strings"
)

// chainSynthesisLeadKeyPrefix prefixes every chain-synthesis lead key.
const chainSynthesisLeadKeyPrefix = "chain-synthesis:"

// chainSynthesisLeadKey builds a bounded, order-stable key from the real leaf
// components a synthesis spans. Falls back to the endpoint keys only when neither
// endpoint could contribute a root (legacy rows with no recoverable provenance).
func chainSynthesisLeadKey(roots []string, source, sink chainNode) string {
	seen := map[string]bool{}
	var uniq []string
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" || seen[root] {
			continue
		}
		seen[root] = true
		uniq = append(uniq, root)
	}
	if len(uniq) == 0 {
		return chainSynthesisLeadKeyPrefix + source.LeadKey + ":" + sink.LeadKey
	}
	sort.Strings(uniq)
	return chainSynthesisLeadKeyPrefix + strings.Join(uniq, ":")
}

func yieldNextFromChainSynthesis(opts yieldNextOptions) []yieldNextItem {
	opts = opts.withLedgers()
	graph := loadChainGraph()
	packageIndex := loadPackageStageStatusIndex(opts.PackageRoot)
	var nodes []chainNode
	for _, node := range filterChainNodes(graph.Nodes, "open", 0) {
		if chainNodeIsInfrastructure(node) {
			continue
		}
		if _, ok := chainNodeKnownWallWithOptions(node, opts); ok {
			continue
		}
		if packageIndex.Suppresses(node) {
			continue
		}
		nodes = append(nodes, node)
	}
	candidates := chainBridgeCandidates(nodes, 8)
	if len(candidates) == 0 {
		return nil
	}
	openPairs := map[string]bool{}
	for _, bridge := range filterChainBridges(graph.Bridges, "open", 0) {
		openPairs[bridge.SourceLeadKey+"\x00"+bridge.SinkLeadKey] = true
	}
	var fresh []chainBridgeCandidate
	for _, candidate := range candidates {
		if openPairs[candidate.Source.LeadKey+"\x00"+candidate.Sink.LeadKey] {
			continue
		}
		fresh = append(fresh, candidate)
	}
	if len(fresh) == 0 {
		return nil
	}
	top := fresh[0]
	rewardCeiling := maxInt(top.Source.RewardCeiling, top.Sink.RewardCeiling)
	priority := minInt(170, 145+minInt(18, top.Score/8)+rewardPriority(rewardCeiling))
	if _, ok := recentNoProgressLeadAttemptFromRecords(top.Source, opts.feedback, opts.outcomes); ok {
		priority -= 70
	}
	if _, ok := recentNoProgressLeadAttemptFromRecords(top.Sink, opts.feedback, opts.outcomes); ok {
		priority -= 70
	}
	// Compose the key from the non-synthetic roots, never from the endpoint keys
	// themselves: nesting the endpoint keys is what grew multi-hundred-character
	// lead keys and split one lead's history across many escalation rows.
	roots := append(chainNodeSynthesisRoots(top.Source), chainNodeSynthesisRoots(top.Sink)...)
	depth := maxInt(chainNodeSynthesisDepth(top.Source), chainNodeSynthesisDepth(top.Sink)) + 1

	return []yieldNextItem{{
		Kind:             "chain-synthesis",
		Priority:         priority,
		LeadKey:          chainSynthesisLeadKey(roots, top.Source, top.Sink),
		SynthesisDepth:   depth,
		SynthesisRoots:   roots,
		RelatedLeadKeys:  []string{top.Source.LeadKey, top.Sink.LeadKey},
		Stage:            "bridge-synthesis",
		RewardCeilingUSD: rewardCeiling,
		Skill:            "feedback-loop-optimizer",
		NextCommand:      fmt.Sprintf("./bin/appleworm-mem chain synthesize -n 6 -source %s -sink %s && ./bin/appleworm-mem yield-plan next -n 5", shellQuote(top.Source.LeadKey), shellQuote(top.Sink.LeadKey)),
		Why:              fmt.Sprintf("two existing chain components need LLM bridge synthesis: source=%s sink=%s reason=%s", top.Source.LeadKey, top.Sink.LeadKey, top.Reason),
		RequiredArtifact: "persisted chain_graph.json bridge rows with falsifiable probe, required_artifact, and reject_if; do not package synthesis output",
		RejectIf:         "chain synthesize produces no validated bridge rows or only return-code/no-boundary artifacts",
	}}
}
