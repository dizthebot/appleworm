package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

type chainGraph struct {
	Version   int           `json:"version"`
	UpdatedAt string        `json:"updated_at"`
	Nodes     []chainNode   `json:"nodes"`
	Bridges   []chainBridge `json:"bridges,omitempty"`
}

type chainNode struct {
	LeadKey       string `json:"lead_key"`
	Surface       string `json:"surface"`
	Strategy      string `json:"strategy"`
	Stage         string `json:"stage"`
	Artifact      string `json:"artifact"`
	Evidence      string `json:"evidence,omitempty"`
	FAR           string `json:"far,omitempty"`
	CurrentTier   string `json:"current_tier"`
	TargetTier    string `json:"target_tier"`
	RewardCeiling int    `json:"reward_ceiling_usd,omitempty"`
	NextUpgrade   string `json:"next_upgrade"`
	Status        string `json:"status"`
	Source        string `json:"source"`
	UpdatedAt     string `json:"updated_at"`
	// SynthesisDepth is the typed provenance of a chain-synthesis pseudo-component:
	// 0 means a real leaf component. Gates key off this field, never off the shape
	// of LeadKey; the key-derived fallback exists only for rows persisted before the
	// field was added. Kept a scalar so chainNode stays == comparable (see the
	// unchanged-node checks in upsertChainNode / refreshChainGraphEvidenceState).
	SynthesisDepth int `json:"synthesis_depth,omitempty"`
	// Requires/Grants/GrantRung are the TYPED chain positions copied from the matching escalation row
	// (learning.LeadRoutingIdentity) by applyChainNodePositions; LinkStage is that row's escalation
	// stage, which gates link depth. Bridges compose on these fields only. All scalars, so chainNode
	// stays == comparable.
	Requires  learning.Position `json:"requires,omitempty"`
	Grants    learning.Position `json:"grants,omitempty"`
	GrantRung string            `json:"grant_rung,omitempty"`
	LinkStage string            `json:"link_stage,omitempty"`
}

type chainComposition struct {
	LeadKey          string   `json:"lead_key"`
	Surface          string   `json:"surface,omitempty"`
	Strategy         string   `json:"strategy,omitempty"`
	FAR              string   `json:"far,omitempty"`
	Stage            string   `json:"stage"`
	CurrentTier      string   `json:"current_tier"`
	TargetTier       string   `json:"target_tier"`
	CurrentArtifact  string   `json:"current_artifact"`
	RecommendedLane  string   `json:"recommended_lane"`
	Skill            string   `json:"skill"`
	RewardCeilingUSD int      `json:"reward_ceiling_usd"`
	ChainProbability float64  `json:"chain_probability,omitempty"`
	ConfirmationDebt int      `json:"confirmation_debt,omitempty"`
	MissingArtifacts []string `json:"missing_artifacts"`
	NextUpgrade      string   `json:"next_upgrade"`
	CoolingReason    string   `json:"cooling_reason,omitempty"`
	HardwareGated    bool     `json:"hardware_gated,omitempty"`

	// Dedupe inputs (never serialized): the escalation stage depth and evidence freshness of the node.
	linkStageRank int
	evidenceUnix  int64
}

// laneScopeHardwareGated reports whether a yield lane scope requires physical hardware (a paired
// device or radios) a headless host cannot provide, so a row routed to it can never be serviced and
// must not raise a "queue starvation" alert (which would drive a wasted overseer model pass every
// cycle). Scope is a controlled vocabulary from data/intel/apple_yield_lanes.json.
func laneScopeHardwareGated(scope string) bool {
	switch scope {
	case "iOS / device", "Wireless proximity":
		return true
	}
	return false
}

func cmdChain(args []string) {
	sub := "suggest"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	switch sub {
	case "backfill":
		_, n := mutateChainGraphCount(func(graph *chainGraph) int {
			return backfillChainGraph(graph)
		})
		fmt.Printf("backfilled chain graph: %d change(s)\n", n)
	case "record":
		fs := flag.NewFlagSet("chain record", flag.ExitOnError)
		lead := fs.String("lead", "", "lead key")
		surface := fs.String("surface", "", "surface")
		strategy := fs.String("strategy", "", "strategy")
		stage := fs.String("stage", "", "chain stage")
		artifact := fs.String("artifact", "", "artifact summary")
		evidence := fs.String("evidence", "", "evidence path")
		currentTier := fs.String("current-tier", "", "current bounty tier")
		targetTier := fs.String("target-tier", "", "target bounty tier")
		reward := fs.Int("reward", 0, "reward ceiling USD")
		next := fs.String("next", "", "next upgrade action")
		status := fs.String("status", "open", "open|submitted|walled|chained")
		_ = fs.Parse(args)
		if strings.TrimSpace(*lead) == "" || strings.TrimSpace(*stage) == "" || strings.TrimSpace(*next) == "" {
			fmt.Fprintln(os.Stderr, "chain record: -lead -stage -next required")
			os.Exit(2)
		}
		if err := validateChainEvidencePath(*evidence); err != nil {
			fmt.Fprintln(os.Stderr, "chain record:", err)
			os.Exit(2)
		}
		node := chainNode{
			LeadKey:       *lead,
			Surface:       *surface,
			Strategy:      *strategy,
			Stage:         *stage,
			Artifact:      *artifact,
			Evidence:      *evidence,
			CurrentTier:   *currentTier,
			TargetTier:    *targetTier,
			RewardCeiling: *reward,
			NextUpgrade:   *next,
			Status:        *status,
			Source:        "manual",
			UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
		mutateChainGraph(func(graph *chainGraph) bool {
			return upsertChainNode(graph, node)
		})
		fmt.Println("recorded")
	case "compose":
		fs := flag.NewFlagSet("chain compose", flag.ExitOnError)
		status := fs.String("status", "open", "status filter; all disables")
		search := fs.String("search", "", "only compose nodes matching search text")
		limit := fs.Int("n", 8, "maximum rows")
		jsonOut := fs.Bool("json", false, "emit JSON")
		healthProbe := fs.Bool("health-probe", false, "validate command flags and JSON output without composing the full graph")
		_ = fs.Parse(args)
		if *healthProbe {
			if !*jsonOut {
				fmt.Fprintln(os.Stderr, "chain compose: -health-probe requires -json")
				os.Exit(2)
			}
			emitJSON([]chainComposition{})
			return
		}
		graph, _ := mutateChainGraphCount(func(graph *chainGraph) int {
			return backfillChainGraph(graph)
		})
		lanes, err := loadAppleYieldLanes(appleYieldLanesPath())
		if err != nil {
			fmt.Fprintln(os.Stderr, "chain compose:", err)
			os.Exit(1)
		}
		nodes := filterChainNodes(graph.Nodes, *status, 0)
		nodes = filterChainNodesBySearch(nodes, *search)
		rows := composeChainNodes(nodes, lanes.Lanes, 0)
		rows = coolNoProgressChainCompositions(rows, feedbackRecordsForYieldNext(250))
		if *limit > 0 && len(rows) > *limit {
			rows = rows[:*limit]
		}
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printChainCompositions(rows)
	case "synthesize":
		cmdChainSynthesize(args)
	case "positions":
		cmdChainPositions(args)
	case "positions-backfill":
		cmdChainPositionsBackfill(args)
	case "bridges-reconcile":
		cmdChainBridgesReconcile(args)
	case "candidates":
		cmdChainCandidates(args)
	case "pivots":
		cmdChainPivots(args)
	case "gaps":
		cmdChainGaps(args)
	case "list", "suggest":
		fs := flag.NewFlagSet("chain "+sub, flag.ExitOnError)
		status := fs.String("status", "open", "status filter; all disables")
		limit := fs.Int("n", 12, "maximum rows")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		graph, _ := mutateChainGraphCount(func(graph *chainGraph) int {
			return backfillChainGraph(graph)
		})
		rows := filterChainNodes(graph.Nodes, *status, *limit)
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printChainNodes(rows)
	default:
		fmt.Fprintln(os.Stderr, "chain: expected suggest|list|compose|synthesize|positions|positions-backfill|bridges-reconcile|candidates|gaps|record|backfill")
		os.Exit(2)
	}
}

func validateChainEvidencePath(evidence string) error {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" || strings.HasPrefix(evidence, "<<ccr:") {
		return nil
	}
	for _, candidate := range chainEvidencePathCandidates(evidence) {
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		if info.IsDir() {
			return fmt.Errorf("evidence path must be a file: %s", evidence)
		}
		return nil
	}
	return fmt.Errorf("evidence path is not readable: %s", evidence)
}

func chainGraphPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_CHAIN_GRAPH")); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(learning.FindingsFile()), "chain_graph.json")
}

func loadChainGraph() chainGraph {
	return loadChainGraphUnlocked()
}

func loadChainGraphUnlocked() chainGraph {
	raw, err := os.ReadFile(chainGraphPath())
	if err != nil {
		return chainGraph{Version: 1}
	}
	var graph chainGraph
	if err := json.Unmarshal(raw, &graph); err != nil {
		return chainGraph{Version: 1}
	}
	if graph.Version == 0 {
		graph.Version = 1
	}
	// Generated nodes are structured as surface:strategy. Older ledgers admitted
	// surface: rows with an empty strategy before producer validation existed.
	// Enforce the same invariant at the storage boundary so every graph consumer,
	// including yield routing, ignores those legacy aliases.
	valid := graph.Nodes[:0]
	for _, node := range graph.Nodes {
		if malformedGeneratedChainNode(node) {
			continue
		}
		valid = append(valid, node)
	}
	graph.Nodes = valid
	return graph
}

func saveChainGraph(graph chainGraph) {
	if err := withChainGraphLock(func() error {
		return saveChainGraphUnlocked(graph)
	}); err != nil {
		fmt.Fprintln(os.Stderr, "chain graph:", err)
	}
}

func saveChainGraphUnlocked(graph chainGraph) error {
	graph.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, _ := json.MarshalIndent(graph, "", "  ")
	return atomicWritePackageFile(chainGraphPath(), append(raw, '\n'), 0o644)
}

func mutateChainGraph(fn func(*chainGraph) bool) chainGraph {
	graph, _ := mutateChainGraphCount(func(graph *chainGraph) int {
		if fn(graph) {
			return 1
		}
		return 0
	})
	return graph
}

func mutateChainGraphCount(fn func(*chainGraph) int) (chainGraph, int) {
	var graph chainGraph
	n := 0
	if err := withChainGraphLock(func() error {
		graph = loadChainGraphUnlocked()
		n = fn(&graph)
		if n > 0 {
			return saveChainGraphUnlocked(graph)
		}
		return nil
	}); err != nil {
		fmt.Fprintln(os.Stderr, "chain graph:", err)
		if graph.Version == 0 {
			graph = loadChainGraphUnlocked()
		}
	}
	return graph, n
}

func chainGraphLockTimeout() time.Duration {
	timeout := 15 * time.Second
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_CHAIN_GRAPH_LOCK_TIMEOUT_MS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Millisecond
		}
	}
	return timeout
}

func withChainGraphLock(fn func() error) error {
	lockPath := chainGraphPath() + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	timeout := chainGraphLockTimeout()
	deadline := time.Now().Add(timeout)
	sleep := 25 * time.Millisecond
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			return fn()
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("chain graph lock timeout after %s: %s", timeout.Round(time.Millisecond), lockPath)
		}
		time.Sleep(sleep)
		if sleep < 250*time.Millisecond {
			sleep *= 2
		}
	}
}

func backfillChainGraph(graph *chainGraph) int {
	return backfillChainGraphWithOutcomesAndWalled(graph, learning.RecentOutcomeEvents(2000), learning.ListEscalations("walled"))
}

func backfillChainGraphWithOutcomes(graph *chainGraph, outcomes []learning.OutcomeEvent) int {
	return backfillChainGraphWithOutcomesAndWalled(graph, outcomes, learning.ListEscalations("walled"))
}

func backfillChainGraphWithOptions(graph *chainGraph, opts yieldNextOptions) int {
	opts = opts.withLedgers()
	return backfillChainGraphWithOutcomesAndWalled(graph, opts.chainOutcomes, opts.walledEscalations)
}

func backfillChainGraphWithOutcomesAndWalled(graph *chainGraph, outcomes []learning.OutcomeEvent, walled []learning.Escalation) int {
	changed := refreshChainGraphEvidenceStateWithWalled(graph, walled)
	if n := suppressChainNodesFromPreTargetHoldOutcomes(graph, outcomes); n > 0 {
		changed += n
	}
	for _, finding := range learning.ConfirmedFindings() {
		node := chainNodeFromFinding(finding)
		if node.LeadKey == "" {
			continue
		}
		if upsertChainNodeWithWalled(graph, node, walled) {
			changed++
		}
	}
	for _, event := range outcomes {
		node, ok := chainNodeFromHoldOutcome(event)
		if !ok {
			continue
		}
		if upsertChainNodeWithWalled(graph, node, walled) {
			changed++
		}
	}
	if n := applyTerminalOutcomeWalls(graph, outcomes); n > 0 {
		changed += n
	}
	if n := applyClosedManifestSuppressions(graph); n > 0 {
		changed += n
	}
	if n := applyChainNodePositions(graph, learning.EscalationPositionIndex()); n > 0 {
		changed += n
	}
	if n := refreshDeterministicChainBridgeProbes(graph); n > 0 {
		changed += n
	}
	if n := reconcileChainBridges(graph); n > 0 {
		changed += n
	}
	return changed
}

// applyClosedManifestSuppressions marks open chain nodes as suppressed when the
// canonical lead workspace manifest is closed. This stops conversion-pressure
// and chain-upgrade generators from re-serving leads that have already been
// exhausted or retired in the manifest, even when stale hold outcomes still
// exist in the ledger. Manual and already-terminal nodes are left untouched.
func applyClosedManifestSuppressions(graph *chainGraph) int {
	changed := 0
	for i := range graph.Nodes {
		node := &graph.Nodes[i]
		if chainNodeTerminalStatus(node.Status) {
			continue
		}
		if strings.ToLower(strings.TrimSpace(node.Source)) == "manual" {
			continue
		}
		info, err := learning.LeadWorkspaceForKey(node.LeadKey)
		if err != nil {
			continue
		}
		manifest, ok := learning.LeadDossierFor(info)
		if !ok {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(manifest.Status))
		if status != "closed" {
			continue
		}
		node.Status = "suppressed"
		node.NextUpgrade = fmt.Sprintf("canonical manifest closed: %s", firstNonEmpty([]string{manifest.CloseReason}, "no close reason"))
		node.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		changed++
	}
	return changed
}

func chainNodeClosedRelatedHardWallReason(node chainNode) (string, bool) {
	nodeUpdated := chainNodeUpdatedUnix(node)
	seen := map[string]bool{}
	for _, key := range chainNodeDossierKeys(node) {
		dossier, ok := chainLeadDossierForKey(key)
		if !ok {
			continue
		}
		if reason, ok := chainClosedHardWallReasonForDossier(node, dossier, nodeUpdated); ok {
			return reason, true
		}
		for _, related := range dossier.RelatedLeads {
			for _, relatedKey := range bountyLeadLeaseIdentityVariants(related) {
				relatedKey = strings.TrimSpace(relatedKey)
				if relatedKey == "" || seen[relatedKey] {
					continue
				}
				seen[relatedKey] = true
				relatedDossier, ok := chainLeadDossierForKey(relatedKey)
				if !ok {
					continue
				}
				if reason, ok := chainClosedHardWallReasonForDossier(node, relatedDossier, nodeUpdated); ok {
					return fmt.Sprintf("related lead dossier closed by hard wall (%s): %s", relatedDossier.LeadKey, reason), true
				}
			}
		}
	}
	return "", false
}

func chainNodeDossierKeys(node chainNode) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range []string{node.LeadKey, node.Surface, node.Strategy} {
		for _, key := range bountyLeadLeaseIdentityVariants(raw) {
			key = strings.TrimSpace(key)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func chainLeadDossierForKey(key string) (learning.LeadWorkspaceManifest, bool) {
	info, err := learning.LeadWorkspaceForKey(key)
	if err != nil {
		return learning.LeadWorkspaceManifest{}, false
	}
	return learning.LeadDossierFor(info)
}

func chainClosedHardWallReasonForDossier(node chainNode, dossier learning.LeadWorkspaceManifest, nodeUpdated int64) (string, bool) {
	if !strings.EqualFold(strings.TrimSpace(dossier.Status), "closed") {
		return "", false
	}
	reason := strings.TrimSpace(dossier.CloseReason)
	if !strings.HasPrefix(reason, "hard_wall:") && !strings.HasPrefix(reason, "hard_wall_propagated:") {
		return "", false
	}
	if strings.EqualFold(strings.TrimSpace(node.Source), "manual") && nodeUpdated > 0 && dossier.ClosedUnix > 0 && nodeUpdated > dossier.ClosedUnix {
		return "", false
	}
	return firstNonEmpty([]string{reason}, "closed hard-wall dossier"), true
}

func chainNodeUpdatedUnix(node chainNode) int64 {
	updated := strings.TrimSpace(node.UpdatedAt)
	if updated == "" {
		return 0
	}
	if ts, err := time.Parse(time.RFC3339, updated); err == nil {
		return ts.Unix()
	}
	return 0
}

// applyTerminalOutcomeWalls marks open chain nodes as walled when a matching
// outcome records a hard wall (walled/wall/dead). This stops hard-walled
// chain-upgrade rows from being re-served indefinitely while the hunter waits
// for a separate escalation row that may never be created.
func applyTerminalOutcomeWalls(graph *chainGraph, outcomes []learning.OutcomeEvent) int {
	changed := 0
	for i := range graph.Nodes {
		if chainNodeTerminalStatus(graph.Nodes[i].Status) {
			continue
		}
		for _, e := range outcomes {
			if !isTerminalChainOutcome(e) {
				continue
			}
			if !outcomeMatchesChainNode(graph.Nodes[i], e) {
				continue
			}
			graph.Nodes[i].Status = "walled"
			graph.Nodes[i].NextUpgrade = fmt.Sprintf("hard wall recorded in outcome ledger: %s", firstNonEmpty([]string{e.Note}, e.Outcome))
			graph.Nodes[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			changed++
			break
		}
	}
	return changed
}

func isTerminalChainOutcome(e learning.OutcomeEvent) bool {
	switch strings.ToLower(strings.TrimSpace(e.Outcome)) {
	case "walled", "wall", "dead", "patched-public", "audited-neg", "known-neg":
		return true
	}
	return false
}

func outcomeMatchesChainNode(node chainNode, e learning.OutcomeEvent) bool {
	nodeLead := strings.ToLower(strings.TrimSpace(node.LeadKey))
	nodeSurface := strings.ToLower(strings.TrimSpace(node.Surface))
	nodeStrategy := strings.ToLower(strings.TrimSpace(node.Strategy))
	nodeFAR := strings.ToLower(strings.TrimSpace(node.FAR))

	eventLead := strings.ToLower(strings.TrimSpace(e.Lead))
	if nodeLead != "" && eventLead != "" {
		if nodeLead == eventLead {
			return true
		}
		nodeToken := compactLeadKey(nodeLead)
		eventToken := compactLeadKey(eventLead)
		if nodeToken != "" && eventToken != "" &&
			(strings.HasSuffix(nodeToken, eventToken) || strings.HasSuffix(eventToken, nodeToken)) {
			return true
		}
	}
	if nodeSurface != "" && nodeStrategy != "" {
		if nodeSurface == strings.ToLower(strings.TrimSpace(e.Surface)) && nodeStrategy == strings.ToLower(strings.TrimSpace(e.Strategy)) {
			return true
		}
	}
	if nodeFAR != "" && nodeFAR == strings.ToLower(strings.TrimSpace(e.FAR)) {
		return true
	}
	return false
}

func suppressChainNodesFromPreTargetHoldOutcomes(graph *chainGraph, outcomes []learning.OutcomeEvent) int {
	blocked := map[string]learning.OutcomeEvent{}
	for _, event := range outcomes {
		if !chainOutcomePreTargetBlocked(event) {
			continue
		}
		lead, ok := chainNodeLeadKeyFromOutcome(event)
		if !ok {
			continue
		}
		blocked[canonicalChainLeadAlias(lead)] = event
	}
	if len(blocked) == 0 {
		return 0
	}
	changed := 0
	for i := range graph.Nodes {
		node := &graph.Nodes[i]
		if !chainNodeGeneratedSource(node.Source) {
			continue
		}
		event, ok := blocked[canonicalChainLeadAlias(node.LeadKey)]
		if !ok {
			continue
		}
		next := fmt.Sprintf("suppressed: pre-target admission blocker is not a validated chain primitive; retry only after target admission changes: %s", firstNonEmpty([]string{event.Note}, event.Outcome))
		if strings.EqualFold(strings.TrimSpace(node.Status), "suppressed") && node.NextUpgrade == next {
			continue
		}
		node.Status = "suppressed"
		node.NextUpgrade = next
		node.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		changed++
	}
	return changed
}

func canonicalChainLeadAlias(lead string) string {
	lead = strings.ToLower(strings.TrimSpace(lead))
	for strings.HasPrefix(lead, "yield:yield:") {
		lead = strings.TrimPrefix(lead, "yield:")
	}
	return lead
}

func chainNodeFromHoldOutcome(e learning.OutcomeEvent) (chainNode, bool) {
	outcome := strings.ToLower(strings.TrimSpace(e.Outcome))
	if outcome != "hold" && !rejectedRuntimePositiveBacklog(e) {
		return chainNode{}, false
	}
	lead, ok := chainNodeLeadKeyFromOutcome(e)
	if !ok {
		return chainNode{}, false
	}
	if chainOutcomePreTargetBlocked(e) {
		return chainNode{}, false
	}
	if !runtimePositiveHoldOutcome(e) {
		return chainNode{}, false
	}
	text := strings.ToLower(strings.Join([]string{e.Surface, e.Strategy, e.Note, e.Class, e.Method, e.Location}, " "))
	stage := "validated-primitive"
	currentTier := "D"
	targetTier := "B"
	reward := 25000
	next := "convert runtime-positive primitive through a distinct Apple victim, privileged/default consumer, or denied-baseline protected target before packaging"
	switch {
	case containsAny(text, "arbitrary write", "arbitrary read", "controlled write", "controlled read", "task-port", "pc control"):
		stage = "controlled-primitive"
		currentTier = "B"
		targetTier = "S"
		reward = 500000
		next = "attempt Target Flag, PC/code execution, or protected state readback in the real victim path"
	case containsAny(text, "race", "toctou", "symlink", "outside write", "archive extraction", "ditto", "applearchive"):
		stage = "race-primitive"
		currentTier = "D"
		targetTier = "B"
		reward = 100000
		next = "find privileged/default Apple consumer or protected denied-baseline target for this race primitive"
	case containsAny(text, "tcc", "sandbox", "protected"):
		stage = "sandbox-data-primitive"
		currentTier = "C"
		targetTier = "B"
		reward = 100000
		next = "upgrade to protected bytes, TCC.db mutation, or App Sandbox sensitive-data chain"
	}
	source := "hold-outcome"
	if outcome == "rejected" {
		source = "rejected-conversion-backlog"
	}
	return chainNode{
		LeadKey:       lead,
		Surface:       e.Surface,
		Strategy:      e.Strategy,
		Stage:         stage,
		Artifact:      "hold",
		Evidence:      e.Evidence,
		FAR:           e.FAR,
		CurrentTier:   currentTier,
		TargetTier:    targetTier,
		RewardCeiling: reward,
		NextUpgrade:   next,
		Status:        "open",
		Source:        source,
		UpdatedAt:     time.Unix(e.Unix, 0).UTC().Format(time.RFC3339),
	}, true
}

// runtimePositiveHoldOutcome is the fail-closed admission contract for the
// rewarded HOLD class. A generic or infrastructure-blocked HOLD is scheduler
// state, not evidence of a primitive. Only producers that explicitly record
// target admission and pin the primitive, delivery boundary, and readable
// artifact may create a validated chain node.
func runtimePositiveHoldOutcome(e learning.OutcomeEvent) bool {
	if !e.PreTargetBlockedSet || e.PreTargetBlocked {
		return false
	}
	if strings.TrimSpace(e.Primitive) == "" || strings.TrimSpace(e.Boundary) == "" {
		return false
	}
	return validateChainEvidencePath(strings.TrimSpace(e.Evidence)) == nil && strings.TrimSpace(e.Evidence) != ""
}

func chainNodeLeadKeyFromOutcome(e learning.OutcomeEvent) (string, bool) {
	surface := strings.TrimSpace(e.Surface)
	strategy := strings.TrimSpace(e.Strategy)
	if lead := strings.TrimSpace(e.Lead); lead != "" {
		if chainNodeHasEmptyGeneratedSuffix(lead, surface, strategy) {
			return "", false
		}
		return lead, true
	}
	if surface == "" || strategy == "" {
		return "", false
	}
	return surface + ":" + strategy, true
}

func chainOutcomePreTargetBlocked(e learning.OutcomeEvent) bool {
	if e.PreTargetBlockedSet {
		return e.PreTargetBlocked
	}
	// Migration-only fallback for outcome rows written before
	// pre_target_blocked_set existed. New producers must use -pre-target-blocked.
	text := strings.ToLower(strings.Join([]string{e.Note, e.Outcome, e.Surface, e.Strategy, e.Class, e.Method, e.Location}, " "))
	return strings.Contains(text, "target_trigger_sent=0") ||
		strings.Contains(text, "payload_sent=0") ||
		strings.Contains(text, "observer_armed=0") ||
		strings.Contains(text, "gate0_artifact=none") ||
		strings.Contains(text, "pre_target") ||
		strings.Contains(text, "pre-target")
}

func chainNodeHasEmptyGeneratedSuffix(lead, surface, strategy string) bool {
	lead = strings.TrimSpace(lead)
	surface = strings.TrimSpace(surface)
	strategy = strings.TrimSpace(strategy)
	return strategy == "" && surface != "" && lead == surface+":"
}

func chainNodeGeneratedSource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "finding-ledger", "hold-outcome", "rejected-conversion-backlog":
		return true
	default:
		return false
	}
}

func chainNodeTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "walled", "submitted", "chained", "dead", "suppressed":
		return true
	default:
		return false
	}
}

func malformedGeneratedChainNode(node chainNode) bool {
	return chainNodeGeneratedSource(node.Source) && chainNodeHasEmptyGeneratedSuffix(node.LeadKey, node.Surface, node.Strategy)
}

func rejectedRuntimePositiveBacklog(e learning.OutcomeEvent) bool {
	if strings.ToLower(strings.TrimSpace(e.Outcome)) != "rejected" {
		return false
	}
	text := strings.ToLower(strings.Join([]string{e.Surface, e.Strategy, e.Note, e.Class, e.Method, e.Location}, " "))
	primitiveFired := containsAny(text,
		"runtime-positive", "primitive fired", "race hit", "hit at attempt", "overwrote", "outside write", "wrote outside", "controlled write", "controlled read", "side effect observed")
	conversionNeeded := containsAny(text,
		"package_block=true until converted", "until converted", "needs distinct", "no distinct", "same-uid attacker-writable", "protected side effect", "protected target", "protected denied-baseline")
	return primitiveFired && conversionNeeded
}

func chainNodeFromFinding(f learning.Finding) chainNode {
	text := strings.ToLower(strings.Join([]string{f.Surface, f.Strategy, f.Kind, f.Note}, " "))
	stage := "side-effect"
	currentTier := "C"
	targetTier := "B"
	reward := 0
	next := "upgrade to protected bytes/pixels/location/credentials or TCC.db mutation"
	switch {
	case f.Kind == "flag":
		stage = "target-flag"
		currentTier = "B"
		targetTier = "A"
		reward = 10000
		next = "chain captured flag primitive into sandbox escape, kernel, browser, or remote/proximity delivery"
	case f.Kind == "crash":
		stage = "crash"
		currentTier = "D"
		targetTier = "A"
		next = "prove distinct Apple victim, controlled read/write, then Target Flag or auto-processing delivery"
	case strings.Contains(text, "gatekeeper"):
		stage = "gatekeeper"
		currentTier = "A"
		targetTier = "A"
		reward = 100000
		next = "prove Safari download, quarantine bit, standard open path, and bypassed Gatekeeper decision"
	case strings.Contains(text, "kernel"):
		stage = "kernel-primitive"
		currentTier = "A"
		targetTier = "S"
		reward = 500000
		next = "convert to task-port, kernel Target Flag, or remote/browser/proximity kernel chain"
	case strings.Contains(text, "sandbox"):
		stage = "sandbox-foothold"
		currentTier = "C"
		targetTier = "A"
		reward = 100000
		next = "chain to protected sensitive data, privileged action, TCC.db mutation, App Sandbox escape, or kernel primitive"
	case strings.Contains(text, "tcc"):
		stage = "tcc-data"
		currentTier = "C"
		targetTier = "B"
		reward = 10000
		next = "upgrade read to protected bytes, TCC.db mutation, or App Sandbox sensitive-data chain"
	case strings.Contains(text, "webkit") || strings.Contains(text, "browser") || strings.Contains(text, "jsc"):
		stage = "browser-primitive"
		currentTier = "D"
		targetTier = "A"
		reward = 300000
		next = "chain WebContent primitive to sandbox escape, then kernel if possible"
	case strings.Contains(text, "awdl") || strings.Contains(text, "airdrop") || strings.Contains(text, "wireless") || strings.Contains(text, "proximity"):
		stage = "wireless-entry"
		currentTier = "C"
		targetTier = "S"
		reward = 1000000
		next = "prove proximity delivery into Apple daemon and AP-control or Target Flag path"
	}
	lead := strings.TrimSpace(f.Sig)
	if lead == "" {
		lead = strings.TrimSpace(f.Surface + ":" + f.Strategy)
	}
	return chainNode{
		LeadKey:       lead,
		Surface:       f.Surface,
		Strategy:      f.Strategy,
		Stage:         stage,
		Artifact:      f.Kind,
		Evidence:      f.Evidence,
		FAR:           f.FAR,
		CurrentTier:   currentTier,
		TargetTier:    targetTier,
		RewardCeiling: reward,
		NextUpgrade:   next,
		Status:        "open",
		Source:        "finding-ledger",
		UpdatedAt:     time.Unix(f.Unix, 0).UTC().Format(time.RFC3339),
	}
}

func upsertChainNode(graph *chainGraph, node chainNode) bool {
	return upsertChainNodeWithWalled(graph, node, nil)
}

func upsertChainNodeWithWalled(graph *chainGraph, node chainNode, walled []learning.Escalation) bool {
	node = chainNodeWithEvidenceStateWithWalled(node, walled)
	if strings.TrimSpace(node.LeadKey) == "" {
		return false
	}
	if malformedGeneratedChainNode(node) {
		return false
	}
	i, exact := chainNodeUpsertIndex(graph.Nodes, node.LeadKey)
	if i >= 0 && !exact {
		// A routing-prefix twin ("leak|lead:leak|lead:X" for a stored "X") names the same lead: the
		// stored node stands, no new node is minted, and the twin never overwrites it (twins carry
		// different evidence text, so overwriting would flip the node every pass).
		return false
	}
	if i >= 0 {
		// Keep the derived typed positions so an unchanged node stays == and the ledger is not
		// rewritten every pass.
		node.Requires, node.Grants, node.GrantRung, node.LinkStage = graph.Nodes[i].Requires, graph.Nodes[i].Grants, graph.Nodes[i].GrantRung, graph.Nodes[i].LinkStage
		if graph.Nodes[i].Source == "manual" && node.Source != "manual" {
			return false
		}
		if chainNodeGeneratedSource(node.Source) && chainNodeTerminalStatus(graph.Nodes[i].Status) {
			return false
		}
		if graph.Nodes[i] == node {
			return false
		}
		graph.Nodes[i] = node
		return true
	}
	graph.Nodes = append(graph.Nodes, node)
	return true
}

// chainNodeUpsertIndex finds the stored node a lead key belongs to: the exact key first (exact=true),
// else the first node with the same routing identity (learning.LeadRoutingIdentity strips "yield:"
// and "<kind>|lead:" wrappers), so new "leak|lead:leak|lead:X" twins stop creating nodes. -1 = none.
func chainNodeUpsertIndex(nodes []chainNode, leadKey string) (int, bool) {
	for i := range nodes {
		if nodes[i].LeadKey == leadKey {
			return i, true
		}
	}
	id := learning.LeadRoutingIdentity(leadKey)
	if id == "" {
		return -1, false
	}
	for i := range nodes {
		if learning.LeadRoutingIdentity(nodes[i].LeadKey) == id {
			return i, false
		}
	}
	return -1, false
}

func refreshChainGraphEvidenceState(graph *chainGraph) int {
	return refreshChainGraphEvidenceStateWithWalled(graph, learning.ListEscalations("walled"))
}

func refreshChainGraphEvidenceStateWithWalled(graph *chainGraph, walled []learning.Escalation) int {
	changed := 0
	for i := range graph.Nodes {
		node := chainNodeWithEvidenceStateWithWalled(graph.Nodes[i], walled)
		if graph.Nodes[i] == node {
			continue
		}
		graph.Nodes[i] = node
		changed++
	}
	return changed
}

func chainNodeWithEvidenceState(node chainNode) chainNode {
	return chainNodeWithEvidenceStateWithWalled(node, nil)
}

func chainNodeWithEvidenceStateWithWalled(node chainNode, walled []learning.Escalation) chainNode {
	if !chainNodeMissingEvidenceWithWalled(node, walled) {
		return node
	}
	node.Status = "stale-evidence"
	node.NextUpgrade = fmt.Sprintf("restore or replace missing chain evidence artifact before chain-upgrade: %s", strings.TrimSpace(node.Evidence))
	return node
}

func chainNodeMissingEvidence(node chainNode) bool {
	return chainNodeMissingEvidenceWithWalled(node, nil)
}

func chainNodeMissingEvidenceWithWalled(node chainNode, walled []learning.Escalation) bool {
	if strings.ToLower(strings.TrimSpace(node.Status)) != "open" {
		return false
	}
	evidence := strings.TrimSpace(node.Evidence)
	if evidence == "" || strings.HasPrefix(evidence, "<<ccr:") {
		return false
	}
	if chainNodeEvidenceBackedByWalledEscalationWithList(node, walled) {
		return false
	}
	if chainEvidencePathExists(evidence) {
		return false
	}
	return true
}

func chainNodeEvidenceBackedByWalledEscalation(node chainNode) bool {
	return chainNodeEvidenceBackedByWalledEscalationWithList(node, nil)
}

func chainNodeEvidenceBackedByWalledEscalationWithList(node chainNode, walled []learning.Escalation) bool {
	if walled == nil {
		walled = learning.ListEscalations("walled")
	}
	for _, esc := range walled {
		if !chainNodeMatchesEscalation(node, esc) {
			continue
		}
		return true
	}
	return false
}

func chainEvidencePathExists(evidence string) bool {
	for _, candidate := range chainEvidencePathCandidates(evidence) {
		if _, err := os.Stat(candidate); err == nil {
			return true
		}
	}
	return false
}

func chainEvidencePathCandidates(evidence string) []string {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" {
		return nil
	}
	candidates := []string{evidence}
	if !filepath.IsAbs(evidence) {
		graphDir := filepath.Dir(chainGraphPath())
		candidates = append(candidates,
			filepath.Join(graphDir, evidence),
			filepath.Clean(filepath.Join(graphDir, "..", "..", evidence)),
		)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		candidate = filepath.Clean(candidate)
		if seen[candidate] {
			continue
		}
		seen[candidate] = true
		out = append(out, candidate)
	}
	return out
}

func filterChainNodes(nodes []chainNode, status string, limit int) []chainNode {
	status = strings.ToLower(strings.TrimSpace(status))
	out := make([]chainNode, 0, len(nodes))
	for _, node := range nodes {
		if malformedGeneratedChainNode(node) {
			continue
		}
		if status != "" && status != "all" && strings.ToLower(strings.TrimSpace(node.Status)) != status {
			continue
		}
		out = append(out, node)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RewardCeiling != out[j].RewardCeiling {
			return out[i].RewardCeiling > out[j].RewardCeiling
		}
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func filterChainNodesBySearch(nodes []chainNode, query string) []chainNode {
	tokens := chainSearchTokens(query)
	if len(tokens) == 0 {
		return nodes
	}
	matchTokens := chainHighSignalSearchTokens(tokens)
	if len(matchTokens) == 0 {
		matchTokens = tokens
	}
	out := make([]chainNode, 0, len(nodes))
	for _, node := range nodes {
		nodeTokens := chainNodeSearchTokenSet(node)
		for _, tok := range matchTokens {
			if chainNodeMatchesSearchToken(nodeTokens, tok) {
				out = append(out, node)
				break
			}
		}
	}
	return out
}

func chainNodeMatchesSearchToken(nodeTokens map[string]bool, tok string) bool {
	if nodeTokens[tok] {
		return true
	}
	if len(tok) < 6 {
		return false
	}
	for nodeTok := range nodeTokens {
		if strings.Contains(nodeTok, tok) {
			return true
		}
	}
	return false
}

func chainNodeSearchTokenSet(node chainNode) map[string]bool {
	out := map[string]bool{}
	for _, tok := range chainSearchTokens(chainNodeSearchText(node)) {
		out[tok] = true
	}
	return out
}

func chainHighSignalSearchTokens(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if chainGenericSearchToken(tok) {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func chainGenericSearchToken(tok string) bool {
	switch tok {
	case "action", "artifact", "boundary", "broker", "build", "consumer", "conversion",
		"daemon", "data", "fda", "file", "gate", "hardware", "host", "lane", "lead", "pipeline",
		"primitive", "producer", "read", "runtime", "sandbox", "service", "services",
		"shared", "stage", "stock", "target", "trigger", "user", "victim":
		return true
	default:
		return false
	}
}

func chainSearchTokens(query string) []string {
	seen := map[string]bool{}
	var out []string
	for _, tok := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		tok = strings.TrimSpace(tok)
		if len(tok) < 3 || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	return out
}

func chainNodeSearchText(node chainNode) string {
	return strings.ToLower(strings.Join([]string{
		node.LeadKey,
		node.Surface,
		node.Strategy,
		node.FAR,
		node.Stage,
		node.Artifact,
		node.Evidence,
		node.NextUpgrade,
	}, " "))
}

func composeChainNodes(nodes []chainNode, lanes []yieldLane, limit int) []chainComposition {
	return composeChainNodesWithOptions(nodes, lanes, limit, yieldNextOptions{}.withLedgers())
}

func composeChainNodesWithOptions(nodes []chainNode, lanes []yieldLane, limit int, opts yieldNextOptions) []chainComposition {
	opts = opts.withLedgers()
	rows := make([]chainComposition, 0, len(nodes))
	for _, node := range nodes {
		if malformedGeneratedChainNode(node) {
			continue
		}
		if _, ok := chainNodeKnownWallWithOptions(node, opts); ok {
			continue
		}
		if chainNodeIsInfrastructure(node) {
			continue
		}
		if chainNodeMatchesSubmittedSurface(node) {
			continue
		}
		eligibleLanes := chainNodeEligibleYieldLanes(node, lanes)
		if len(eligibleLanes) == 0 {
			continue
		}
		text := strings.ToLower(strings.Join([]string{
			node.LeadKey,
			node.Surface,
			node.Strategy,
			node.Stage,
			node.Artifact,
			node.NextUpgrade,
		}, " "))
		matches := rankYieldLanes(text, eligibleLanes, 3)
		if len(matches) == 0 {
			matches = rankYieldLanes(node.TargetTier+" "+node.Stage, eligibleLanes, 1)
		}
		if len(matches) == 0 {
			continue
		}
		lane := matches[0]
		laneHardwareGated := false
		for _, m := range matches {
			if laneScopeHardwareGated(m.Scope) {
				laneHardwareGated = true
				break
			}
		}
		stats := chainCompositionAdvisoryStats(chainComposition{
			LeadKey:         node.LeadKey,
			Surface:         node.Surface,
			Strategy:        node.Strategy,
			FAR:             node.FAR,
			Stage:           node.Stage,
			CurrentTier:     node.CurrentTier,
			TargetTier:      node.TargetTier,
			CurrentArtifact: node.Artifact,
			HardwareGated:   laneHardwareGated,
		}, opts.feedback, opts.outcomes, "", laneHardwareGated)
		rows = append(rows, chainComposition{
			LeadKey:          node.LeadKey,
			Surface:          node.Surface,
			Strategy:         node.Strategy,
			FAR:              node.FAR,
			Stage:            node.Stage,
			CurrentTier:      node.CurrentTier,
			TargetTier:       node.TargetTier,
			CurrentArtifact:  node.Artifact,
			RecommendedLane:  lane.LaneID,
			HardwareGated:    laneHardwareGated,
			Skill:            lane.Skill,
			RewardCeilingUSD: lane.RewardCeilingUSD,
			ChainProbability: stats.ChainProbability,
			ConfirmationDebt: stats.ConfirmationDebt,
			MissingArtifacts: lane.RequiredArtifacts,
			NextUpgrade:      lane.NextUpgrade,
			linkStageRank:    learning.ImpactStageRank(learning.Stage(node.LinkStage)),
			evidenceUnix:     chainNodeUpdatedUnix(node),
		})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].RewardCeilingUSD != rows[j].RewardCeilingUSD {
			return rows[i].RewardCeilingUSD > rows[j].RewardCeilingUSD
		}
		return rows[i].LeadKey < rows[j].LeadKey
	})
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

func chainNodeMatchesSubmittedSurface(node chainNode) bool {
	note := strings.Join([]string{node.Artifact, node.Evidence, node.NextUpgrade}, " ")
	candidates := []learning.AttemptResult{
		{Surface: node.Surface, Strategy: node.Strategy, Note: note},
		{Surface: node.LeadKey, Strategy: node.Strategy, Note: note},
		{Surface: strings.Join([]string{
			node.LeadKey,
			node.Surface,
			node.Strategy,
			node.Stage,
			node.Artifact,
			node.Evidence,
			node.NextUpgrade,
		}, " "), Note: note},
	}
	for _, candidate := range candidates {
		if learning.IsSubmittedSurface(candidate) {
			return true
		}
	}
	return false
}

func chainNodeIsInfrastructure(node chainNode) bool {
	if strings.HasPrefix(strings.ToLower(node.Surface), "meta:") ||
		strings.EqualFold(node.Strategy, "appleworm-completeness-audit") ||
		strings.EqualFold(node.Strategy, "meta-evolve") {
		return true
	}
	text := strings.ToLower(strings.Join([]string{
		node.LeadKey,
		node.Surface,
		node.Strategy,
		node.Stage,
		node.Artifact,
		node.NextUpgrade,
		node.Source,
	}, " "))
	return containsAny(text,
		"infra-blocker",
		"feedback-transient-infra",
		"feedback ledger",
		"feedback-loop",
		"feedback loop",
		"verify-vm oracle",
		"appleworm verify-vm",
		"appleworm:verify-vm",
		"loop-health",
		"infrastructure-repair",
	)
}

func coolNoProgressChainCompositions(rows []chainComposition, records []learning.FeedbackRecord) []chainComposition {
	if len(rows) == 0 {
		return rows
	}
	out := append([]chainComposition(nil), rows...)
	reasons := map[string]string{}
	for i := range out {
		lane := out[i].RecommendedLane
		reason, ok := reasons[lane]
		if !ok {
			reason, ok = recentNoProgressLaneAttemptFromRecords(lane, records)
			if ok {
				reasons[lane] = reason
			}
		}
		if ok {
			out[i].CoolingReason = fmt.Sprintf("recent lane-level no-progress for %s (%s)", lane, reason)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		leftCooled := out[i].CoolingReason != ""
		rightCooled := out[j].CoolingReason != ""
		return !leftCooled && rightCooled
	})
	return out
}

func chainNodeEligibleYieldLanes(node chainNode, lanes []yieldLane) []yieldLane {
	out := make([]yieldLane, 0, len(lanes))
	for _, lane := range lanes {
		if chainNodeEligibleForYieldLane(node, lane) {
			out = append(out, lane)
		}
	}
	return out
}

func chainNodeEligibleForYieldLane(node chainNode, lane yieldLane) bool {
	if chainYieldLaneRequiresCurrentKernelPACPrimitive(lane) && !chainNodeHasCurrentKernelPACPrimitive(node) {
		return false
	}
	if !lane.TargetFlagRequired && !strings.Contains(strings.ToLower(lane.ID+" "+lane.Skill), "target-flag") {
		return true
	}
	return chainNodeHasTargetFlagCapablePrimitive(node)
}

func chainYieldLaneRequiresCurrentKernelPACPrimitive(lane yieldLane) bool {
	laneKey := strings.ToLower(strings.Join([]string{lane.ID, lane.Skill}, " "))
	return strings.Contains(laneKey, "kernel-pac") || strings.Contains(laneKey, "pac-dataonly")
}

func chainNodeHasCurrentKernelPACPrimitive(node chainNode) bool {
	if strings.EqualFold(strings.TrimSpace(node.Stage), "kernel-primitive") {
		return true
	}
	current := strings.ToLower(strings.Join([]string{
		node.LeadKey,
		node.Surface,
		node.Strategy,
		node.Stage,
		node.Artifact,
		node.Evidence,
	}, " "))
	if !containsAny(current,
		"kernel",
		"xnu",
		"iokit",
		"driverkit",
		"iosurface",
		"task-port",
		"mach-port",
	) {
		return false
	}
	return containsAny(current,
		"primitive",
		"panic",
		"oob read",
		"oob write",
		"memory disclosure",
		"controlled read",
		"controlled write",
		"arbitrary read",
		"arbitrary write",
		"arbitrary r/w",
		"read/write",
		"task-port",
		"pc control",
		"register control",
		"control-flow",
		"pac bypass",
		"pac failure",
		"data-only",
	)
}

func chainNodeHasTargetFlagCapablePrimitive(node chainNode) bool {
	current := strings.ToLower(strings.Join([]string{
		node.LeadKey,
		node.Surface,
		node.Strategy,
		node.Stage,
		node.Artifact,
		node.Evidence,
	}, " "))
	return containsAny(current,
		"flag_captured",
		"target_flag=captured",
		"target flag captured",
		"target-flag captured",
		"tcc.db write",
		"tcc.db mutation",
		"tcc database mutation",
		"integrity_flag",
		"controlled write",
		"arbitrary write",
		"arbitrary r/w",
		"read/write primitive",
		"kernel read/write",
		"task-port",
		"task port",
		"register control",
		"pc control",
		"control-flow",
		"controlled call",
		"code execution",
	)
}

func printChainNodes(nodes []chainNode) {
	if len(nodes) == 0 {
		fmt.Println("(no chain nodes)")
		return
	}
	fmt.Println("Chain graph nodes. Use these to turn partial artifacts into higher Apple bounty classes.")
	for _, node := range nodes {
		fmt.Printf("lead=%s stage=%s current=%s target=%s reward=$%d status=%s\n", node.LeadKey, node.Stage, node.CurrentTier, node.TargetTier, node.RewardCeiling, node.Status)
		fmt.Printf("  artifact: %s evidence=%s\n", node.Artifact, node.Evidence)
		fmt.Printf("  next: %s\n", node.NextUpgrade)
	}
}

func printChainCompositions(rows []chainComposition) {
	if len(rows) == 0 {
		fmt.Println("(no chain compositions)")
		return
	}
	fmt.Println("Chain compositions. Work these before packaging equivalent low-tier artifacts.")
	for _, row := range rows {
		fmt.Printf("lead=%s stage=%s current=%s target=%s lane=%s reward=$%d skill=%s\n", row.LeadKey, row.Stage, row.CurrentTier, row.TargetTier, row.RecommendedLane, row.RewardCeilingUSD, row.Skill)
		fmt.Printf("  current: %s\n", row.CurrentArtifact)
		fmt.Printf("  next: %s\n", row.NextUpgrade)
		if row.CoolingReason != "" {
			fmt.Printf("  cooled: %s\n", row.CoolingReason)
		}
		if len(row.MissingArtifacts) > 0 {
			fmt.Printf("  missing: %s\n", strings.Join(row.MissingArtifacts, " | "))
		}
	}
}
