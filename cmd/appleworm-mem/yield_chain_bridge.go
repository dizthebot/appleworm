package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func yieldNextFromChainBridges(opts yieldNextOptions) []yieldNextItem {
	graph := loadChainGraph()
	bridges := filterChainBridges(graph.Bridges, "open", 0)
	if len(bridges) == 0 {
		return nil
	}
	var items []yieldNextItem
	for _, bridge := range bridges {
		if bridge.BridgeKey == "" {
			continue
		}
		if chainBridgeSameEndpoint(bridge) {
			continue
		}
		if chainBridgeHasPseudoEndpoint(bridge, graph.Nodes) {
			continue
		}
		if chainBridgeHasTerminalEndpoint(bridge, graph.Nodes) {
			continue
		}
		// Re-check the composition rule on the live graph: only a bridge that still composes produces.
		if chainBridgeRetireReason(bridge, graph.Nodes) != "" {
			continue
		}
		priority := chainBridgeYieldPriority(bridge)
		nextCommand := chainBridgeNextCommand(bridge)
		why := chainBridgeWhy(bridge)
		status := ""
		statusNote := ""
		failureClass := ""
		failureSubtype := ""
		nextCommandPivot := false
		if reason, fc, fst, ok := recentNoProgressBridgeAttemptFromRecords(bridge, opts.feedback); ok {
			failureClass = fc
			failureSubtype = fst
			priority -= 55
			nextCommand = chainBridgeCooldownNextCommand(bridge)
			nextCommandPivot = true
			why = fmt.Sprintf("%s; recent bridge-level no-progress (%s), require fresh SIP-on/external-state delta before retrying bridge probe", why, reason)
			status = "routed-no-progress"
			statusNote = fmt.Sprintf("recent bridge-level no-progress (%s); require fresh SIP-on/external-state delta before retrying bridge probe", reason)
			if failureClass == "" {
				failureClass = "transient-infra"
			}
			if failureSubtype == "" {
				failureSubtype = "bridge-no-progress"
			}
		}
		stats := chainBridgeAdvisoryStats(bridge, opts.feedback)
		item := yieldNextItem{
			Kind:             "chain-bridge",
			Priority:         priority,
			LeadKey:          bridge.BridgeKey,
			RelatedLeadKeys:  bridge.RelatedLeadKeys,
			Stage:            "bridge-hunt",
			RewardCeilingUSD: bridge.RewardCeiling,
			Skill:            bridge.Skill,
			NextCommand:      nextCommand,
			NextCommandPivot: nextCommandPivot,
			Why:              why,
			RequiredArtifact: bridge.RequiredArtifact,
			RejectIf:         bridge.RejectIf,
			Status:           status,
			StatusNote:       statusNote,
			FailureClass:     failureClass,
			FailureSubtype:   failureSubtype,
		}
		chainApplyAdvisoryToItem(&item, stats)
		items = append(items, item)
	}
	return items
}

func chainBridgeHasPseudoEndpoint(bridge chainBridge, nodes []chainNode) bool {
	for _, endpoint := range []string{bridge.SourceLeadKey, bridge.SinkLeadKey} {
		if chainBridgeEndpointIsPseudo(endpoint, nodes) {
			return true
		}
	}
	return false
}

func chainBridgeEndpointIsPseudo(endpoint string, nodes []chainNode) bool {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return false
	}
	if chainBridgePseudoLeadKey(endpoint) {
		return true
	}
	endpointID := chainBridgeEndpointIdentity(endpoint)
	for _, node := range nodes {
		if !chainNodeIsChainBridgePseudoComponent(node) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(node.LeadKey), endpoint) {
			return true
		}
		if endpointID != "" && chainBridgeEndpointIdentity(node.LeadKey, node.Surface, node.Strategy) == endpointID {
			return true
		}
	}
	return false
}

func chainBridgeHasTerminalEndpoint(bridge chainBridge, nodes []chainNode) bool {
	for _, endpoint := range []string{bridge.SourceLeadKey, bridge.SinkLeadKey} {
		if chainBridgeEndpointIsTerminal(endpoint, nodes) {
			return true
		}
	}
	return false
}

func chainBridgeEndpointIsTerminal(endpoint string, nodes []chainNode) bool {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" || len(nodes) == 0 {
		return false
	}
	exactFound := false
	for _, node := range nodes {
		if !strings.EqualFold(strings.TrimSpace(node.LeadKey), endpoint) {
			continue
		}
		exactFound = true
		if chainBridgeNodeStatusTerminal(node.Status) {
			return true
		}
	}
	if exactFound {
		return false
	}
	endpointID := chainBridgeEndpointIdentity(endpoint)
	if endpointID == "" {
		return false
	}
	hasOpenAlias := false
	hasTerminalAlias := false
	for _, node := range nodes {
		if chainBridgeEndpointIdentity(node.LeadKey, node.Surface, node.Strategy) != endpointID {
			continue
		}
		if chainBridgeNodeStatusTerminal(node.Status) {
			hasTerminalAlias = true
		} else {
			hasOpenAlias = true
		}
	}
	return hasTerminalAlias && !hasOpenAlias
}

func chainBridgeNodeStatusTerminal(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "open":
		return false
	default:
		return true
	}
}

func chainBridgeYieldPriority(bridge chainBridge) int {
	priority := 155
	if bridge.RewardCeiling >= 500000 {
		priority += 25
	} else if bridge.RewardCeiling >= 100000 {
		priority += 15
	}
	if bridge.Confidence > 0 {
		priority += minInt(20, bridge.Confidence/5)
	}
	return priority
}

func chainBridgeNextCommand(bridge chainBridge) string {
	probe := strings.TrimSpace(bridge.Probe)
	if probe == "" {
		probe = "drive the bridge probe and capture the required artifact"
	}
	return fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json && %s", shellQuote(bridge.BridgeKey), shellQuote(bridge.Target), probe)
}

func chainBridgeCooldownNextCommand(bridge chainBridge) string {
	search := strings.TrimSpace(bridge.Target)
	if search == "" {
		search = strings.TrimSpace(bridge.Boundary)
	}
	if search == "" {
		search = strings.TrimSpace(bridge.BridgeKey)
	}
	return fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json && ./bin/appleworm-mem chain compose -search %s -json -n 20", shellQuote(bridge.BridgeKey), shellQuote(bridge.Target), shellQuote(search))
}

func chainBridgeWhy(bridge chainBridge) string {
	origin := "LLM-synthesized"
	if bridge.Source == "deterministic-fallback" {
		origin = "deterministic-fallback"
	}
	parts := []string{
		origin + " targeted bridge hunt from two existing chain components",
		"source=" + bridge.SourceLeadKey,
		"sink=" + bridge.SinkLeadKey,
	}
	if bridge.Hypothesis != "" {
		parts = append(parts, bridge.Hypothesis)
	}
	if bridge.Boundary != "" {
		parts = append(parts, "boundary: "+bridge.Boundary)
	}
	if bridge.Source != "" {
		src := bridge.Source
		if bridge.Model != "" {
			src += "/" + bridge.Model
		}
		parts = append(parts, "synthesizer="+src)
	}
	return strings.Join(parts, "; ")
}

func recentNoProgressBridgeAttempt(bridge chainBridge) (string, string, string, bool) {
	return recentNoProgressBridgeAttemptFromRecords(bridge, feedbackRecordsForYieldNext(250))
}

func recentNoProgressBridgeAttemptFromRecords(bridge chainBridge, records []learning.FeedbackRecord) (string, string, string, bool) {
	keys := chainBridgeIdentitySet(bridge)
	if len(keys) == 0 {
		return "", "", "", false
	}
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" || !feedbackMatchesBridge(keys, r) {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
		failure := strings.ToLower(strings.TrimSpace(r.FailureClass))
		next := strings.ToLower(strings.TrimSpace(r.NextAction))
		if !containsAny(outcome, "hold", "wall", "parsed", "rejected", "invalid") &&
			!containsAny(failure, "transient-infra", "no-distinct-victim", "reachability-wall") &&
			!containsAny(next, "retry-later") {
			continue
		}
		text := strings.ToLower(strings.Join([]string{r.Lead, r.Target, r.Boundary, r.Input, r.OracleResult, r.Artifact, r.MemoryWrite}, " "))
		if containsAny(text, "sip disabled", "no sip-on", "sip-on gui", "tart_root_writable", "guest stopped", "both guests stopped") {
			return "sip-on-gui/transient-infra precondition", "transient-infra", "sip-on-gui", true
		}
		return bountyNoProgressReason(outcome, failure, next), r.FailureClass, r.FailureSubtype, true
	}
	return "", "", "", false
}

func chainBridgeIdentitySet(bridge chainBridge) map[string]bool {
	keys := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if key := strings.ToLower(raw); key != "" {
			keys[key] = true
		}
		if compact := compactLeadKey(raw); compact != "" {
			keys[compact] = true
		}
		for _, tok := range identityTokens(raw) {
			if len(tok) >= 4 && !genericBridgeIdentityToken(tok) {
				keys[tok] = true
			}
		}
	}
	add(bridge.BridgeKey)
	add(bridge.SourceLeadKey)
	add(bridge.SinkLeadKey)
	for _, related := range bridge.RelatedLeadKeys {
		add(related)
	}
	return keys
}

func genericBridgeIdentityToken(tok string) bool {
	if genericIdentityToken(tok) {
		return true
	}
	switch tok {
	case "bridge", "root", "target", "flag", "probe":
		return true
	default:
		return false
	}
}

func feedbackMatchesBridge(keys map[string]bool, r learning.FeedbackRecord) bool {
	if lead := strings.ToLower(strings.TrimSpace(r.Lead)); lead != "" && keys[lead] {
		return true
	}
	if compact := compactLeadKey(r.Lead); compact != "" && keys[compact] {
		return true
	}
	text := strings.ToLower(strings.Join([]string{r.Lead, r.Target, r.Boundary, r.Input, r.OracleResult, r.Artifact, r.MemoryWrite}, " "))
	return vicinityTextMatchesTokens(text, keys)
}

// Chain-compose lane: the bridge lane's consumer of the composer v2 output. It leases STRICT
// composable_now chains only (every link at artifact depth, positions and capabilities matched, final
// rung rated). A loose or rung-capped chain is steered through chain-demand on its weakest link instead.
const (
	chainComposeMaxAttempts = 3        // leases per chain signature before it stops being offered
	chainComposeDecay       = 20       // priority lost per earlier attempt
	chainComposeMaxAgeSec   = 6 * 3600 // a candidate list older than this is stale: refresh rewrites it every pass
	chainComposeBasePrio    = 150      // + 5 x proven rank (S 180, A 170, B 160)
)

var chainComposeSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

func chainComposeLeadKey(c learning.ChainCandidate) string {
	return "chain-compose:" + strings.Trim(chainComposeSlugRe.ReplaceAllString(strings.ToLower(c.ID), "-"), "-")
}

func chainComposeAttempts(key string, records []learning.FeedbackRecord) int {
	actions, observations := 0, 0
	for _, r := range records {
		if !strings.EqualFold(strings.TrimSpace(r.Lead), key) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Kind)) {
		case "action":
			actions++
		case "observation":
			observations++
		}
	}
	return max(actions, observations)
}

func yieldNextFromChainCompose(opts yieldNextOptions) []yieldNextItem {
	return chainComposeItems(learning.LoadChainCandidateStore, time.Now().Unix(), opts.feedback)
}

func chainComposeItems(load func() (learning.ChainCandidateStore, bool), now int64, records []learning.FeedbackRecord) []yieldNextItem {
	store, ok := load()
	if !ok || store.UpdatedUnix <= 0 || now-store.UpdatedUnix > chainComposeMaxAgeSec {
		return nil
	}
	seen := map[string]bool{}
	var items []yieldNextItem
	for _, c := range store.Candidates {
		if !c.ComposableNow || c.NeedsHopVerification || c.RungCapped {
			continue
		}
		key := chainComposeLeadKey(c)
		if seen[key] {
			continue
		}
		seen[key] = true
		attempts := chainComposeAttempts(key, records)
		if attempts >= chainComposeMaxAttempts {
			continue
		}
		var related []string
		for _, l := range c.Links {
			related = append(related, l.LeadKey)
		}
		surface := ""
		if n := len(c.Links); n > 0 {
			surface = c.Links[n-1].Surface
		}
		items = append(items, yieldNextItem{
			Kind:             yieldQueueKindChainCompose,
			Priority:         chainComposeBasePrio + 5*c.ProvenRank - chainComposeDecay*attempts,
			LeadKey:          key,
			RelatedLeadKeys:  related,
			Stage:            "chain-compose",
			ImpactClass:      string(c.Impact),
			ExpectedValue:    c.EV,
			ChainProbability: c.ProbProduct,
			NextCommand:      fmt.Sprintf("./bin/appleworm-mem workspace -lead %s -surface %s -json && compose ONE end-to-end chained PoC", shellQuote(key), shellQuote(surface)),
			Why: fmt.Sprintf("strict composable chain %s (%s -> %s, proven tier %s): every link is at artifact depth with positions and capabilities matched; compose ONE end-to-end chained PoC run on the SIP-on victim, capture a Gate 0 distinct-victim artifact for EACH link, then record the result with typed observe fields (-lead %s -requires %s -grants %s -grant-rung <rung reached> -grant-capability <capability> -primitive ... -boundary ... -component-class ...)",
				c.ID, c.Start, c.End, c.ProvenTier, key, c.Start, c.End),
			RequiredArtifact: "one end-to-end chained PoC run on the SIP-on victim with a Gate-0 distinct-victim artifact per link",
			RejectIf:         "any link is replayed from a stale run, a hop is faked in-process, or the chained run does not cross each boundary in a distinct victim",
		})
	}
	return items
}
