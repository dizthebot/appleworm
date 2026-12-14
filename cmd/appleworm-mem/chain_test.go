package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestCallOpenAICompatibleChainSynthesisSendsAuthenticatedChatRequest(t *testing.T) {
	var gotAuth, gotModel, gotPrompt string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		gotModel = body.Model
		if len(body.Messages) > 1 {
			gotPrompt = body.Messages[1].Content
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"bridges\":[]}"}}]}`))
	}))
	defer server.Close()

	text, err := callOpenAICompatibleChainSynthesis(server.URL+"/api/v1", "uncensored-heavy", "secret", "scrubbed bridge packet", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if text != `{"bridges":[]}` {
		t.Fatalf("text=%q", text)
	}
	if gotAuth != "Bearer secret" || gotModel != "uncensored-heavy" || gotPrompt != "scrubbed bridge packet" {
		t.Fatalf("auth/model/prompt=%q/%q/%q", gotAuth, gotModel, gotPrompt)
	}
}

func TestVeniceChainProviderConfigUsesPinnedCatalog(t *testing.T) {
	baseURL, model, err := veniceChainProviderConfig()
	if err != nil {
		t.Fatal(err)
	}
	if baseURL != "https://api.venice.ai/api/v1" {
		t.Fatalf("baseURL=%q", baseURL)
	}
	if model != "qwen-3-8-27b" {
		t.Fatalf("model=%q", model)
	}
}

func TestVeniceChainProviderConfigRejectsCredentialRedirect(t *testing.T) {
	tmp := t.TempDir()
	configPath := filepath.Join(tmp, "providers.json")
	if err := os.WriteFile(configPath, []byte(`{"venice":{"base_url":"https://attacker.invalid/api/v1","models":{"extra-heavy":"qwen-3-8-27b"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_MODEL_PROVIDER_CONFIG", configPath)
	_, _, err := veniceChainProviderConfig()
	if err == nil || !strings.Contains(err.Error(), "official Venice origin") {
		t.Fatalf("expected official-origin rejection, got %v", err)
	}
}

func TestVeniceChainSynthesisPromptIsStructurallyScrubbed(t *testing.T) {
	candidates := []chainBridgeCandidate{{
		Source: chainNode{
			LeadKey:       "private-source-lead",
			Surface:       "/Users/example/private/ImageIO target dump",
			Strategy:      "variant-diff private payload bytes",
			Stage:         "controlled-primitive",
			Artifact:      "/Users/example/private/source-crash.ips",
			Evidence:      "private source excerpt and payload bytes",
			FAR:           "0x4141414141414141",
			CurrentTier:   "C",
			TargetTier:    "B",
			RewardCeiling: 100000,
			NextUpgrade:   "send private payload shape",
		},
		Sink: chainNode{
			LeadKey:       "private-sink-lead",
			Surface:       "/Users/example/private/QuickLook target dump",
			Strategy:      "delivery-bridge private sink payload",
			Stage:         "artifact",
			Artifact:      "/Users/example/private/sink.log",
			Evidence:      "private sink transcript",
			CurrentTier:   "D",
			TargetTier:    "C",
			RewardCeiling: 50000,
		},
		Reason: "private pairing rationale",
	}}

	prompt, aliases := veniceChainSynthesisPrompt(candidates, 2)
	for _, secret := range []string{
		"private-source-lead", "private-sink-lead", "/Users/example/private",
		"private source excerpt", "private sink transcript", "0x4141414141414141",
		"private payload shape", "private pairing rationale", "private payload bytes",
		"private sink payload", "ImageIO target dump", "QuickLook target dump",
	} {
		if strings.Contains(prompt, secret) {
			t.Fatalf("scrubbed prompt leaked %q: %s", secret, prompt)
		}
	}
	if !strings.Contains(prompt, `"source_lead_key": "component-01"`) || !strings.Contains(prompt, `"sink_lead_key": "component-02"`) {
		t.Fatalf("scrubbed prompt missing opaque aliases: %s", prompt)
	}
	if aliases["component-01"] != "private-source-lead" || aliases["component-02"] != "private-sink-lead" {
		t.Fatalf("aliases=%v", aliases)
	}

	bridges := []chainBridge{{SourceLeadKey: "component-01", SinkLeadKey: "component-02"}}
	remapChainBridgeLeadAliases(bridges, aliases)
	if bridges[0].SourceLeadKey != "private-source-lead" || bridges[0].SinkLeadKey != "private-sink-lead" {
		t.Fatalf("remapped bridge=%+v", bridges[0])
	}
}

func TestScrubbedChainStageUsesExactTypedValues(t *testing.T) {
	tests := map[string]string{
		"controlled-primitive":   "primitive",
		"validated-primitive":    "primitive",
		"race-primitive":         "primitive",
		"sandbox-data-primitive": "primitive",
		"target-flag":            "target-flag",
		"artifact":               "artifact",
		"not-a-primitive":        "unknown",
		"artifactless":           "unknown",
		"private stage prose":    "unknown",
	}
	for input, want := range tests {
		if got := scrubbedChainStage(input); got != want {
			t.Fatalf("scrubbedChainStage(%q)=%q, want %q", input, got, want)
		}
	}
}

func TestVeniceQuotaCircuitSuppressesRepeatedRequests(t *testing.T) {
	t.Setenv("APPLEWORM_VENICE_SCRUBBED_CHAIN", "1")
	t.Setenv("APPLEWORM_VENICE_API_KEY", "test-key")
	t.Setenv("APPLEWORM_VENICE_PROVIDER_STATE_FILE", filepath.Join(t.TempDir(), "venice-state.json"))
	t.Setenv("APPLEWORM_VENICE_QUOTA_COOLDOWN_SEC", "3600")

	original := callVeniceOpenAICompatible
	defer func() { callVeniceOpenAICompatible = original }()
	calls := 0
	callVeniceOpenAICompatible = func(base, model, apiKey, prompt string, timeout time.Duration) (string, error) {
		calls++
		return "", &openAICompatibleStatusError{Status: http.StatusTooManyRequests, Body: `{"error":{"message":"quota exhausted"}}`}
	}

	if _, _, err := callVeniceChainSynthesis("scrubbed"); err == nil {
		t.Fatal("expected first quota failure")
	}
	if _, _, err := callVeniceChainSynthesis("scrubbed"); err == nil || !strings.Contains(err.Error(), "cooldown") {
		t.Fatalf("expected persisted cooldown on second call, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("Venice request calls=%d, want 1 while quota cooldown is active", calls)
	}
}

func TestChainNodeIsInfrastructureExcludesMetaNodes(t *testing.T) {
	for _, node := range []chainNode{
		{Surface: "meta:completeness", Strategy: "appleworm-completeness-audit"},
		{Surface: "meta:future-check", Strategy: "new-audit"},
		{Surface: "Apple service", Strategy: "meta-evolve"},
	} {
		if !chainNodeIsInfrastructure(node) {
			t.Fatalf("meta node admitted: %+v", node)
		}
	}
	if chainNodeIsInfrastructure(chainNode{Surface: "Apple service", Strategy: "parser-audit"}) {
		t.Fatal("ordinary Apple node filtered")
	}
}

func TestValidateChainEvidencePath(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "artifact.txt")
	if err := os.WriteFile(artifact, []byte("oracle\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateChainEvidencePath(artifact); err != nil {
		t.Fatalf("existing artifact rejected: %v", err)
	}
	if err := validateChainEvidencePath(""); err != nil {
		t.Fatalf("optional empty evidence rejected: %v", err)
	}
	if err := validateChainEvidencePath(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("missing evidence path accepted")
	}
	if err := validateChainEvidencePath(dir); err == nil {
		t.Fatal("directory accepted chain evidence")
	}
}

func TestChainNodeFromFindingClassifiesTCCUpgrade(t *testing.T) {
	node := chainNodeFromFinding(learning.Finding{
		Unix:     time.Now().Unix(),
		Surface:  "sideeffect:tcc",
		Strategy: "fsevents-historical-home-replay",
		Kind:     "leak",
		Sig:      "leak|sideeffect:tcc|fsevents",
		Evidence: "evidence.txt",
	})
	if node.Stage != "tcc-data" {
		t.Fatalf("stage=%q, want tcc-data", node.Stage)
	}
	if node.TargetTier != "B" {
		t.Fatalf("target tier=%q, want B", node.TargetTier)
	}
	if !strings.Contains(node.NextUpgrade, "TCC.db") {
		t.Fatalf("next upgrade=%q, want TCC.db path", node.NextUpgrade)
	}
	if strings.Contains(node.NextUpgrade, "Target Flag") {
		t.Fatalf("next upgrade=%q, read-only TCC side effects should not imply Target Flag work", node.NextUpgrade)
	}
}

func TestChainNodeFromFindingClassifiesCrashAsPrimitiveWork(t *testing.T) {
	node := chainNodeFromFinding(learning.Finding{
		Unix:     time.Now().Unix(),
		Surface:  "QuickLook",
		Strategy: "thumbnail-parser",
		Kind:     "crash",
		Sig:      "crash|quicklook|1234",
	})
	if node.Stage != "crash" {
		t.Fatalf("stage=%q, want crash", node.Stage)
	}
	if node.TargetTier != "A" {
		t.Fatalf("target tier=%q, want A", node.TargetTier)
	}
}

func TestChainNodeFromHoldOutcomeUsesStructuredLead(t *testing.T) {
	evidence := filepath.Join(t.TempDir(), "runtime-positive.txt")
	if err := os.WriteFile(evidence, []byte("distinct Apple victim reached anchored primitive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	node, ok := chainNodeFromHoldOutcome(learning.OutcomeEvent{
		Unix:                time.Now().Unix(),
		Surface:             "high-reward-lead",
		Lead:                "research-intel-pac-bypass-controlled-call-escalation",
		Outcome:             "hold",
		Boundary:            "sandboxed producer -> distinct Apple victim",
		Primitive:           "task-port controlled read",
		Evidence:            evidence,
		Note:                "task-port controlled read primitive reached; needs real Target Flag conversion",
		PreTargetBlocked:    false,
		PreTargetBlockedSet: true,
	})
	if !ok {
		t.Fatal("hold outcome with structured lead was rejected")
	}
	if node.LeadKey != "research-intel-pac-bypass-controlled-call-escalation" {
		t.Fatalf("lead=%q, want structured outcome lead", node.LeadKey)
	}
}

func TestChainNodeFromHoldOutcomeRejectsTypedPreTargetBlocker(t *testing.T) {
	if node, ok := chainNodeFromHoldOutcome(learning.OutcomeEvent{
		Unix:                time.Now().Unix(),
		Surface:             "browser:WebKit",
		Strategy:            "leaf-selector-admission",
		Lead:                "apple-cve-cve-2026-28913-safari-26-5-webkit",
		Outcome:             "hold",
		Note:                "exact leaf selector missing before target trigger",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	}); ok {
		t.Fatalf("pre-target hold generated chain node: %+v", node)
	}
}

func TestChainNodeFromRejectedOutcomeRequiresTypedRuntimeEvidence(t *testing.T) {
	row := learning.OutcomeEvent{
		Unix: time.Now().Unix(), Lead: "rejected-conversion", Surface: "parser",
		Strategy: "runtime-trace", Outcome: "rejected",
		Note:                "runtime-positive primitive fired; needs distinct Apple victim",
		PreTargetBlockedSet: true,
	}
	if node, ok := chainNodeFromHoldOutcome(row); ok {
		t.Fatalf("prose-only rejected row generated chain node: %+v", node)
	}
	evidence := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(evidence, []byte("victim runtime evidence\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	row.Boundary = "attacker input -> Apple victim"
	row.Primitive = "out-of-bounds read"
	row.Evidence = evidence
	if node, ok := chainNodeFromHoldOutcome(row); !ok || node.Source != "rejected-conversion-backlog" {
		t.Fatalf("typed runtime-positive rejected row should enter backlog: ok=%v node=%+v", ok, node)
	}
}

func TestChainNodeFromHoldOutcomeRejectsProducerAbsentWithoutRuntimeEvidence(t *testing.T) {
	if node, ok := chainNodeFromHoldOutcome(learning.OutcomeEvent{
		Unix:           time.Now().Unix(),
		Surface:        "IOGPUFamily",
		Strategy:       "apple-cve-variant",
		Lead:           "yield:apple-cve-cve-2024-44197-macos-15-1-iogpufamily",
		Outcome:        "hold",
		FailureSubtype: "producer-absent",
		Note:           "exact historical producer input is absent; retry later",
	}); ok {
		t.Fatalf("producer-absent hold generated validated primitive: %+v", node)
	}
}

func TestChainNodeFromHoldOutcomeHonorsTypedPreTargetFalse(t *testing.T) {
	evidence := filepath.Join(t.TempDir(), "runtime-positive.txt")
	if err := os.WriteFile(evidence, []byte("distinct Apple victim reached anchored primitive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	node, ok := chainNodeFromHoldOutcome(learning.OutcomeEvent{
		Unix:                time.Now().Unix(),
		Surface:             "browser:WebKit",
		Strategy:            "leaf-selector-admission",
		Lead:                "apple-cve-cve-2026-28913-safari-26-5-webkit",
		Outcome:             "hold",
		Boundary:            "malicious webpage -> WebContent",
		Primitive:           "runtime type confusion",
		Evidence:            evidence,
		Note:                "legacy note mentioned TARGET_TRIGGER_SENT=0 before a later rerun reached target admission",
		PreTargetBlocked:    false,
		PreTargetBlockedSet: true,
	})
	if !ok {
		t.Fatal("explicit pre-target false must allow a runtime-positive hold chain node")
	}
	if node.LeadKey != "apple-cve-cve-2026-28913-safari-26-5-webkit" {
		t.Fatalf("lead=%q, want structured lead", node.LeadKey)
	}
}

func TestSuppressChainNodesFromPreTargetHoldOutcomes(t *testing.T) {
	graph := chainGraph{Version: 1, Nodes: []chainNode{{
		LeadKey:     "apple-cve-cve-2026-28913-safari-26-5-webkit",
		Surface:     "browser:WebKit",
		Strategy:    "leaf-selector-admission",
		Stage:       "validated-primitive",
		Status:      "walled",
		Source:      "hold-outcome",
		NextUpgrade: "hard_wall: invalid pre-target wall",
	}}}
	changed := suppressChainNodesFromPreTargetHoldOutcomes(&graph, []learning.OutcomeEvent{{
		Lead:                "apple-cve-cve-2026-28913-safari-26-5-webkit",
		Outcome:             "hold",
		Note:                "TARGET_TRIGGER_SENT=0 GATE0_ARTIFACT=NONE",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	}})
	if changed != 1 {
		t.Fatalf("changed=%d, want 1", changed)
	}
	if graph.Nodes[0].Status != "suppressed" || !strings.Contains(graph.Nodes[0].NextUpgrade, "pre-target admission blocker") {
		t.Fatalf("node not suppressed: %+v", graph.Nodes[0])
	}
}

func TestSuppressChainNodesFromPreTargetHoldOutcomesNormalizesNestedYieldAlias(t *testing.T) {
	graph := chainGraph{Version: 1, Nodes: []chainNode{
		{LeadKey: "yield:apple-cve-cve-2026-28969-macos-26-5-iokit", Stage: "validated-primitive", Status: "open", Source: "hold-outcome"},
		{LeadKey: "yield:apple-cve-cve-2026-28970-macos-26-5-iokit", Stage: "validated-primitive", Status: "open", Source: "hold-outcome"},
	}}
	changed := suppressChainNodesFromPreTargetHoldOutcomes(&graph, []learning.OutcomeEvent{{
		Lead:                "yield:yield:apple-cve-cve-2026-28969-macos-26-5-iokit",
		Outcome:             "hold",
		Note:                "exact vulnerable Tart base absent; TARGET_TRIGGER_SENT=0",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	}})
	if changed != 1 {
		t.Fatalf("changed=%d, want 1", changed)
	}
	if graph.Nodes[0].Status != "suppressed" {
		t.Fatalf("nested-yield alias node status=%q, want suppressed", graph.Nodes[0].Status)
	}
	if graph.Nodes[1].Status != "open" {
		t.Fatalf("neighbor node status=%q, want open", graph.Nodes[1].Status)
	}
}

func TestChainNodeFromHoldOutcomeRejectsEmptySuffixFallback(t *testing.T) {
	if node, ok := chainNodeFromHoldOutcome(learning.OutcomeEvent{
		Unix:    time.Now().Unix(),
		Surface: "high-reward-lead",
		Outcome: "hold",
		Note:    "task-port controlled read primitive reached; needs real Target Flag conversion",
	}); ok {
		t.Fatalf("empty-strategy generated fallback accepted: %+v", node)
	}
}

func TestComposeChainNodesDoesNotRouteReadOnlyTCCLeakToTargetFlagLane(t *testing.T) {
	node := chainNode{
		LeadKey:       "leak|sideeffect:tcc|fresh-read-only-location-leak",
		Surface:       "sideeffect:tcc",
		Strategy:      "fresh-read-only-location-leak",
		Stage:         "sandbox-foothold",
		Artifact:      "leak",
		CurrentTier:   "C",
		TargetTier:    "A",
		RewardCeiling: 100000,
		NextUpgrade:   "chain to protected sensitive data, privileged action, TCC.db mutation, App Sandbox escape, or kernel primitive",
		Status:        "open",
	}
	lanes := []yieldLane{
		{
			ID:                 "target-flag-harness-factory",
			RewardCeilingUSD:   2000000,
			Skill:              "target-flag-harness-factory",
			TargetFlagRequired: true,
			MatchAny:           []string{"target flag", "tcc.db", "kernel", "arbitrary write"},
			RequiredArtifacts:  []string{"real Target Flag provenance"},
		},
		{
			ID:                "sandbox-sensitive-data",
			RewardCeilingUSD:  100000,
			Skill:             "sandbox-tcc-bypass",
			MatchAny:          []string{"sideeffect:tcc", "sandbox", "protected sensitive data"},
			RequiredArtifacts: []string{"denied baseline plus protected data readback"},
		},
	}

	rows := composeChainNodes([]chainNode{node}, lanes, 0)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want one non-Target-Flag upgrade: %+v", len(rows), rows)
	}
	if rows[0].RecommendedLane != "sandbox-sensitive-data" {
		t.Fatalf("lane=%q, want sandbox-sensitive-data for read-only leak", rows[0].RecommendedLane)
	}
}

func TestComposeChainNodesKeepsTargetFlagLaneForControlledPrimitive(t *testing.T) {
	node := chainNode{
		LeadKey:       "kernel-controlled-write",
		Surface:       "IOKit kernel controlled write",
		Strategy:      "target flag conversion",
		Stage:         "controlled-primitive",
		Artifact:      "controlled write crash",
		CurrentTier:   "B",
		TargetTier:    "S",
		RewardCeiling: 500000,
		NextUpgrade:   "kernel Target Flag capture",
		Status:        "open",
	}
	lanes := []yieldLane{
		{
			ID:                 "target-flag-harness-factory",
			RewardCeilingUSD:   2000000,
			Skill:              "target-flag-harness-factory",
			TargetFlagRequired: true,
			MatchAny:           []string{"target flag", "controlled write", "kernel"},
			RequiredArtifacts:  []string{"real Target Flag provenance"},
		},
	}

	rows := composeChainNodes([]chainNode{node}, lanes, 0)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want Target Flag upgrade: %+v", len(rows), rows)
	}
	if rows[0].RecommendedLane != "target-flag-harness-factory" {
		t.Fatalf("lane=%q, want target-flag-harness-factory", rows[0].RecommendedLane)
	}
}

func TestComposeChainNodesSkipsSubmittedSurfaceTokenFromLeadKey(t *testing.T) {
	dir := t.TempDir()
	learningRoot := filepath.Join(dir, "learning")
	learning.SetDataRoot(learningRoot)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces.json"), "submitted-surfaces", "calaccessd forged cadobjectid")
	node := chainNode{
		LeadKey:       "sideeffect-tcc-calaccessd-forged-cadobjectid-write",
		Surface:       "calaccessd",
		Strategy:      "package-human-handoff",
		Stage:         "sandbox-data-primitive",
		Artifact:      "hold",
		CurrentTier:   "C",
		TargetTier:    "B",
		RewardCeiling: 100000,
		NextUpgrade:   "upgrade to protected bytes, TCC.db mutation, or App Sandbox sensitive-data chain",
		Status:        "open",
	}
	lanes := []yieldLane{{
		ID:               "sandbox-tcc-sensitive-data-lane",
		RewardCeilingUSD: 100000,
		Skill:            "sandbox-tcc-bypass",
		MatchAny:         []string{"calaccessd", "sandbox", "tcc.db"},
		NextUpgrade:      "protected bytes or TCC.db mutation",
	}}

	rows := composeChainNodes([]chainNode{node}, lanes, 0)
	if len(rows) != 0 {
		t.Fatalf("submitted calaccessd chain node emitted rows: %+v", rows)
	}
}

func TestFilterChainNodesSortsByReward(t *testing.T) {
	nodes := []chainNode{
		{LeadKey: "low", Status: "open", RewardCeiling: 1000, UpdatedAt: "2026-01-01T00:00:00Z"},
		{LeadKey: "high", Status: "open", RewardCeiling: 1000000, UpdatedAt: "2026-01-01T00:00:00Z"},
		{LeadKey: "closed", Status: "walled", RewardCeiling: 2000000, UpdatedAt: "2026-01-01T00:00:00Z"},
	}
	got := filterChainNodes(nodes, "open", 0)
	if len(got) != 2 {
		t.Fatalf("nodes=%d, want 2", len(got))
	}
	if got[0].LeadKey != "high" {
		t.Fatalf("top=%q, want high", got[0].LeadKey)
	}
}

func TestUpsertChainNodePreservesGeneratedTerminalStatus(t *testing.T) {
	graph := chainGraph{Version: 1, Nodes: []chainNode{{
		LeadKey:     "kernel-wall",
		Surface:     "IOKit kernel surface",
		Strategy:    "old strategy",
		Stage:       "kernel-primitive",
		NextUpgrade: "hard_wall: exact primitive cannot cross stock boundary",
		Status:      "walled",
		Source:      "finding-ledger",
		UpdatedAt:   "2026-07-17T00:00:00Z",
	}}}

	if upsertChainNode(&graph, chainNode{
		LeadKey:     "kernel-wall",
		Surface:     "IOKit kernel surface refreshed from ledger",
		Strategy:    "refreshed generated strategy",
		Stage:       "kernel-primitive",
		NextUpgrade: "convert to Target Flag",
		Status:      "open",
		Source:      "finding-ledger",
		UpdatedAt:   "2026-07-18T00:00:00Z",
	}) {
		t.Fatalf("generated refresh reopened terminal node: %+v", graph.Nodes[0])
	}
	if graph.Nodes[0].Status != "walled" || !strings.HasPrefix(graph.Nodes[0].NextUpgrade, "hard_wall:") {
		t.Fatalf("terminal wall state was not preserved: %+v", graph.Nodes[0])
	}

	if !upsertChainNode(&graph, chainNode{
		LeadKey:     "kernel-wall",
		Surface:     "IOKit kernel surface manually reopened",
		Strategy:    "new concrete method evidence",
		Stage:       "kernel-primitive",
		NextUpgrade: "rerun with fresh method evidence",
		Status:      "open",
		Source:      "manual",
		UpdatedAt:   "2026-07-19T00:00:00Z",
	}) {
		t.Fatalf("manual reopen should override generated terminal state")
	}
	if graph.Nodes[0].Status != "open" || graph.Nodes[0].Source != "manual" {
		t.Fatalf("manual reopen did not update node: %+v", graph.Nodes[0])
	}
}

func TestBackfillChainGraphDoesNotReopenGeneratedWall(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(root)
	defer learning.SetDataRoot("data/learning")
	writeTestFile(t, filepath.Join(root, "findings.jsonl"), `{"unix":1784410000,"lead":"kernel-wall","surface":"IOKit kernel surface","strategy":"refreshed generated strategy","kind":"leak","sig":"kernel-wall"}`+"\n")
	graph := chainGraph{Version: 1, Nodes: []chainNode{{
		LeadKey:     "kernel-wall",
		Surface:     "IOKit kernel surface",
		Strategy:    "old strategy",
		Stage:       "kernel-primitive",
		NextUpgrade: "hard_wall: exact primitive cannot cross stock boundary",
		Status:      "walled",
		Source:      "finding-ledger",
		UpdatedAt:   "2026-07-17T00:00:00Z",
	}}}

	if got := backfillChainGraphWithOutcomes(&graph, nil); got != 0 {
		t.Fatalf("generated finding backfill reopened terminal node, changes=%d graph=%+v", got, graph)
	}
	if graph.Nodes[0].Status != "walled" || !strings.HasPrefix(graph.Nodes[0].NextUpgrade, "hard_wall:") {
		t.Fatalf("terminal wall state was not preserved after backfill: %+v", graph.Nodes[0])
	}
}

func TestChainNodeKnownWallUsesRelatedClosedHardWallDossier(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "learning"))
	defer learning.SetDataRoot("data/learning")

	lead := "udf-namedstream-childlifetime-uaf-26a428"
	yieldLead := "yield:" + lead
	closedRelated := "yield:udf-childlifetime-uaf-namedstream-reclaim-26a428"
	yieldInfo, err := learning.LeadWorkspaceForKey(yieldLead)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, yieldInfo.ManifestPath, `{
  "version": 1,
  "lead_key": "`+yieldLead+`",
  "status": "open",
  "class": "privileged-sink",
  "updated_unix": 1790889100,
  "related_leads": ["`+closedRelated+`"]
}`)
	closedInfo, err := learning.LeadWorkspaceForKey(closedRelated)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, closedInfo.ManifestPath, `{
  "version": 1,
  "lead_key": "`+closedRelated+`",
  "status": "closed",
  "close_reason": "hard_wall:primitive=UDF child lifetime UAF; flag=N/A; failed=write-infoleak-pac; alternate=v12-v16; root_cause=pointer-heap separation",
  "closed_unix": 1790304716,
  "updated_unix": 1790304716
}`)

	staleManual := chainNode{
		LeadKey:   lead,
		Surface:   "com.apple.filesystems.udf (kernel)",
		Strategy:  "kernel-pac-escalation-lane",
		Stage:     "kernel-primitive",
		Status:    "open",
		Source:    "manual",
		UpdatedAt: "2026-09-24T15:10:04Z",
	}
	reason, ok := chainNodeKnownWallWithOptions(staleManual, yieldNextOptions{})
	if !ok || !strings.Contains(reason, "related lead dossier closed by hard wall") {
		t.Fatalf("related closed hard-wall was not applied: ok=%v reason=%q", ok, reason)
	}

	freshManual := staleManual
	freshManual.UpdatedAt = "2026-09-26T00:00:00Z"
	if reason, ok := chainNodeKnownWallWithOptions(freshManual, yieldNextOptions{}); ok {
		t.Fatalf("fresh manual reopen was suppressed by older related wall: %q", reason)
	}
}

func TestFilterChainNodesSuppressesMalformedGeneratedNodes(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:       "high-reward-lead:",
			Surface:       "high-reward-lead",
			Status:        "open",
			RewardCeiling: 1000000,
			Source:        "hold-outcome",
			UpdatedAt:     "2026-01-02T00:00:00Z",
		},
		{
			LeadKey:       "task-port-overgrant:",
			Surface:       "task-port-overgrant",
			Status:        "open",
			RewardCeiling: 500000,
			Source:        "rejected-conversion-backlog",
			UpdatedAt:     "2026-01-02T00:00:00Z",
		},
		{
			LeadKey:       "manual-colon:",
			Surface:       "manual-colon",
			Status:        "open",
			RewardCeiling: 250000,
			Source:        "manual",
			UpdatedAt:     "2026-01-02T00:00:00Z",
		},
		{
			LeadKey:       "surface:strategy",
			Surface:       "surface",
			Strategy:      "strategy",
			Status:        "open",
			RewardCeiling: 100000,
			Source:        "hold-outcome",
			UpdatedAt:     "2026-01-01T00:00:00Z",
		},
	}
	got := filterChainNodes(nodes, "open", 0)
	if len(got) != 2 {
		t.Fatalf("nodes=%d, want only manual-colon and valid generated rows: %+v", len(got), got)
	}
	seen := map[string]bool{}
	for _, node := range got {
		seen[node.LeadKey] = true
	}
	if !seen["manual-colon:"] || !seen["surface:strategy"] {
		t.Fatalf("filtered rows=%+v, want manual colon row preserved and valid generated row kept", got)
	}
	if seen["high-reward-lead:"] || seen["task-port-overgrant:"] {
		t.Fatalf("malformed generated row survived filter: %+v", got)
	}
}

func TestLoadChainGraphSuppressesMalformedGeneratedNodes(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "chain_graph.json")
	raw := `{
  "version": 1,
  "nodes": [
    {"lead_key":"task-port-overgrant:","surface":"task-port-overgrant","strategy":"","source":"hold-outcome","status":"open"},
    {"lead_key":"task-port overgrant:","surface":"task-port overgrant","strategy":"","source":"rejected-conversion-backlog","status":"open"},
    {"lead_key":"manual-colon:","surface":"manual-colon","strategy":"","source":"manual","status":"open"},
    {"lead_key":"surface:strategy","surface":"surface","strategy":"strategy","source":"hold-outcome","status":"open"}
  ]
}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_CHAIN_GRAPH", path)

	graph := loadChainGraph()
	if len(graph.Nodes) != 2 {
		t.Fatalf("loaded nodes=%d, want manual and structurally valid generated rows only: %+v", len(graph.Nodes), graph.Nodes)
	}
	seen := map[string]bool{}
	for _, node := range graph.Nodes {
		seen[node.LeadKey] = true
	}
	if !seen["manual-colon:"] || !seen["surface:strategy"] {
		t.Fatalf("loaded rows=%+v, want manual-colon and surface:strategy", graph.Nodes)
	}
}

func TestFilterChainNodesBySearchKeepsVicinityRelevantRows(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:  "ql-fda",
			Surface:  "QuickLook ThumbnailsAgent",
			Strategy: "protected file read",
			Status:   "open",
		},
		{
			LeadKey: "webkit-broker",
			Surface: "Safari WebContent GPU broker",
			Status:  "open",
		},
		{
			LeadKey:  "backupd-file-read",
			Surface:  "backupd FDA file read",
			Strategy: "protected file read",
			Status:   "open",
		},
		{
			LeadKey: "pcc-vre",
			Surface: "PCC VRE registration",
			Status:  "open",
		},
	}

	got := filterChainNodesBySearch(nodes, "QuickLook FDA file-read")
	if len(got) != 1 || got[0].LeadKey != "ql-fda" {
		t.Fatalf("filtered=%+v, want only QuickLook sibling row", got)
	}
	if len(filterChainNodesBySearch(nodes, "")) != len(nodes) {
		t.Fatalf("empty search should not filter rows")
	}
}

func TestFilterChainNodesBySearchDoesNotMatchShortTokenInsideWord(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:  "rapportd-rti",
			Surface:  "rapportd RemoteTextInput.framework",
			Strategy: "rti-conversion-lane",
			Status:   "open",
		},
		{
			LeadKey:  "bluetooth-advertise",
			Surface:  "bluetoothd",
			Strategy: "proximity-pairing-ble-advertise",
			Artifact: "artifact",
			Status:   "open",
		},
	}

	got := filterChainNodesBySearch(nodes, "rapportd RemoteTextInput/RTI")
	if len(got) != 1 || got[0].LeadKey != "rapportd-rti" {
		t.Fatalf("filtered=%+v, want only rapportd RTI row", got)
	}
}

func TestComposeChainNodesPicksYieldLane(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:     "webkit-lead",
			Surface:     "Safari WebContent",
			Strategy:    "jsc-rw",
			Stage:       "browser-primitive",
			Artifact:    "crash",
			CurrentTier: "D",
			TargetTier:  "A",
			Status:      "open",
		},
	}
	lanes := []yieldLane{
		{ID: "browser-chain-lane", Skill: "browser-sandbox-chain", RewardCeilingUSD: 1000000, MatchAny: []string{"safari", "webcontent"}},
	}
	rows := composeChainNodes(nodes, lanes, 0)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(rows))
	}
	if rows[0].RecommendedLane != "browser-chain-lane" {
		t.Fatalf("lane=%q, want browser chain", rows[0].RecommendedLane)
	}
}

func TestComposeChainNodesRejectsFutureKernelPACLaneForUserspaceLeak(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:     "leak|lead:apple-cve-cve-2024-23248-macos-14-4-colorsync",
			Surface:     "ColorSync",
			Strategy:    "privileged-sink-gap",
			Stage:       "sandbox-foothold",
			Artifact:    "userspace XPC_PROFILE_DATA file-read leak",
			Evidence:    "ColorSyncXPCAgent profile-data differential",
			CurrentTier: "C",
			TargetTier:  "S",
			Status:      "open",
			NextUpgrade: "chain protected sensitive data, App Sandbox escape, or kernel primitive",
		},
	}
	lanes := []yieldLane{
		{
			ID:                 "kernel-pac-escalation-lane",
			Title:              "Kernel / PAC data-only escalation",
			Skill:              "pac-dataonly-escalation",
			RewardCeilingUSD:   2000000,
			MatchAny:           []string{"kernel", "iokit", "pac"},
			RequiredArtifacts:  []string{"stock kernel panic or controlled primitive evidence"},
			TargetFlagRequired: false,
		},
	}

	rows := composeChainNodes(nodes, lanes, 0)
	if len(rows) != 0 {
		t.Fatalf("userspace-only lead routed to kernel/PAC lane from future next_upgrade: %+v", rows)
	}
}

func TestComposeChainNodesKeepsKernelPACLaneForCurrentKernelPrimitive(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:     "iokit-kernel-controlled-write",
			Surface:     "IOKit kernel userclient",
			Strategy:    "controlled-write",
			Stage:       "controlled-primitive",
			Artifact:    "kernel controlled write panic",
			Evidence:    "panic log shows kernel write primitive",
			CurrentTier: "B",
			TargetTier:  "S",
			Status:      "open",
			NextUpgrade: "kernel primitive -> PAC/data-only impact -> Target Flag",
		},
	}
	lanes := []yieldLane{
		{
			ID:                 "kernel-pac-escalation-lane",
			Title:              "Kernel / PAC data-only escalation",
			Skill:              "pac-dataonly-escalation",
			RewardCeilingUSD:   2000000,
			MatchAny:           []string{"kernel", "iokit", "pac"},
			RequiredArtifacts:  []string{"PAC data-only impact"},
			TargetFlagRequired: false,
		},
	}

	rows := composeChainNodes(nodes, lanes, 0)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want kernel/PAC lane for current kernel primitive: %+v", len(rows), rows)
	}
	if rows[0].RecommendedLane != "kernel-pac-escalation-lane" {
		t.Fatalf("lane=%q, want kernel-pac-escalation-lane", rows[0].RecommendedLane)
	}
}

func TestComposeChainNodesSuppressesMalformedGeneratedNodes(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:     "high-reward-lead:",
			Surface:     "high-reward-lead",
			Stage:       "controlled-primitive",
			Artifact:    "controlled write hold",
			CurrentTier: "B",
			TargetTier:  "S",
			Status:      "open",
			Source:      "hold-outcome",
			NextUpgrade: "attempt Target Flag conversion",
		},
		{
			LeadKey:     "manual-colon:",
			Surface:     "manual-colon",
			Stage:       "controlled-primitive",
			Artifact:    "controlled write hold",
			CurrentTier: "B",
			TargetTier:  "S",
			Status:      "open",
			Source:      "manual",
			NextUpgrade: "attempt Target Flag conversion",
		},
	}
	lanes := []yieldLane{
		{ID: "target-flag-harness-factory", Skill: "target-flag-harness-factory", RewardCeilingUSD: 2000000, MatchAny: []string{"target flag", "controlled-primitive"}},
	}
	rows := composeChainNodes(nodes, lanes, 0)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want only manual colon row composed: %+v", len(rows), rows)
	}
	if rows[0].LeadKey != "manual-colon:" {
		t.Fatalf("lead=%q, want manual colon row preserved", rows[0].LeadKey)
	}
}

func TestChainSynthesizeUsesLLMBridgeRows(t *testing.T) {
	t.Setenv("APPLEWORM_CHAIN_SYNTHESIS_RESPONSE", `{
	  "bridges": [{
	    "source_lead_key": "backupd-appsandbox-xpc",
	    "sink_lead_key": "hfs-parser-control",
	    "hypothesis": "Drive the backupd disk-image attach path into the HFS parser sink in one stock run.",
	    "target": "backupd App Sandbox XPC to HFS parser",
	    "boundary": "sandboxed app input reaches root backupd, diskimagesiod, diskarbitrationd, and hfs.util",
	    "probe": "create sparsebundle, send DiskImagePath, then capture unified log disk6/hfs probe",
	    "required_artifact": "unified log or fs_usage lines showing backupd opened the image and diskarbitrationd probed hfs in distinct root processes",
	    "reject_if": "ResultCode is 0 but no diskimagesiod/diskarbitrationd/hfs side effect appears",
	    "skill": "crash-to-controlled-primitive",
	    "reward_ceiling_usd": 250000,
	    "confidence": 81
	  }]
	}`)
	nodes := []chainNode{
		{
			LeadKey:       "backupd-appsandbox-xpc",
			Surface:       "backupd com.apple.backupd.sandbox.xpc",
			Strategy:      "App Sandbox reaches root disk image attach",
			Stage:         "sandbox-foothold",
			Artifact:      "denied baseline plus backupd ResultCode",
			RewardCeiling: 100000,
			Status:        "open",
		},
		{
			LeadKey:       "hfs-parser-control",
			Surface:       "HFS filesystem parser",
			Strategy:      "kernel/root filesystem parser control",
			Stage:         "controlled-primitive",
			Artifact:      "parser crash/control",
			RewardCeiling: 250000,
			Status:        "open",
		},
	}
	nodes = typeChainFixtureNodes(nodes, "backupd-appsandbox-xpc", "hfs-parser-control")
	candidates := chainBridgeCandidates(nodes, 10)
	if len(candidates) == 0 {
		t.Fatalf("expected backupd/HFS bridge candidate")
	}
	bridges, provider, model := synthesizeChainBridges(candidates, 3)
	bridges = validateChainBridges(bridges, candidates, provider, model)
	if len(bridges) != 1 {
		t.Fatalf("bridges=%+v, want one validated LLM bridge", bridges)
	}
	got := bridges[0]
	if got.Source != "llm-fixture" || got.Model != "fixture" {
		t.Fatalf("source/model=%q/%q, want fixture LLM source", got.Source, got.Model)
	}
	if got.SourceLeadKey != "backupd-appsandbox-xpc" || got.SinkLeadKey != "hfs-parser-control" {
		t.Fatalf("bridge endpoints=%q/%q", got.SourceLeadKey, got.SinkLeadKey)
	}
	if got.BridgeKey == "" || got.RequiredArtifact == "" || got.RejectIf == "" {
		t.Fatalf("bridge missing queue fields: %+v", got)
	}
}

func TestChainSynthesizeSearchRequiresPairCoverage(t *testing.T) {
	candidates := []chainBridgeCandidate{
		{
			Source: chainNode{
				LeadKey:  "race-toctou:ditto-archive-extraction:archive-service-consumer-conversion-protocol-probe",
				Surface:  "ditto archive extraction",
				Strategy: "race primitive reaches AppleArchive extraction",
			},
			Sink: chainNode{
				LeadKey:  "race-toctou:ditto-extract-parent-dir-symlink-race",
				Surface:  "ditto parent-dir symlink race",
				Strategy: "controlled outside write",
			},
			Score: 90,
		},
		{
			Source: chainNode{
				LeadKey:  "research-intel-gatekeeper-quarantine-archive-launchservices",
				Surface:  "Gatekeeper quarantine LaunchServices",
				Strategy: "nested-ditto-zip-safari quarantine archive delivery",
			},
			Sink: chainNode{
				LeadKey:  "research-intel-webkit-gpu-process-ipc-sandbox-hop",
				Surface:  "WebKit GPUProcess IPC",
				Strategy: "sandbox hop",
			},
			Score: 95,
		},
		{
			Source: chainNode{
				LeadKey:  "com.apple.coreservices.quarantine-resolver:path-traversal-file-read",
				Surface:  "CoreServicesUIAgent quarantine resolver Gatekeeper override",
				Strategy: "FDA Gatekeeper path traversal",
			},
			Sink: chainNode{
				LeadKey:  "research-intel-gatekeeper-quarantine-archive-launchservices",
				Surface:  "Gatekeeper quarantine LaunchServices",
				Strategy: "nested-ditto-zip-safari",
			},
			Score: 110,
		},
	}
	if got := filterChainBridgeCandidatesBySearch(candidates, "gatekeeper quarantine ditto"); len(got) != 0 {
		t.Fatalf("unrelated partial matches must not satisfy exact chain search: %+v", got)
	}
	candidates = append(candidates, chainBridgeCandidate{
		Source: chainNode{
			LeadKey:  "research-intel-gatekeeper-quarantine-archive-launchservices",
			Surface:  "Gatekeeper quarantine LaunchServices",
			Strategy: "quarantine archive delivery",
		},
		Sink: chainNode{
			LeadKey:  "race-toctou:ditto-archive-extraction:privileged-consumer-conversion-lane",
			Surface:  "ditto archive extraction privileged consumer",
			Strategy: "race-toctou protected write sink",
		},
		Score: 100,
	})
	got := filterChainBridgeCandidatesBySearch(candidates, "gatekeeper quarantine ditto")
	if len(got) != 1 || got[0].Sink.LeadKey != "race-toctou:ditto-archive-extraction:privileged-consumer-conversion-lane" {
		t.Fatalf("expected only full source/sink query coverage, got %+v", got)
	}
}

func TestChainSynthesizeEndpointFilterRequiresExactPair(t *testing.T) {
	candidates := []chainBridgeCandidate{
		{
			Source: chainNode{LeadKey: "research-intel-gatekeeper-quarantine-archive-launchservices"},
			Sink:   chainNode{LeadKey: "research-intel-webkit-gpu-process-ipc-sandbox-hop"},
			Score:  100,
		},
		{
			Source: chainNode{LeadKey: "research-intel-gatekeeper-quarantine-archive-launchservices"},
			Sink:   chainNode{LeadKey: "race-toctou/ditto-archive-extraction:privileged-consumer-conversion-lane"},
			Score:  100,
		},
	}
	got := filterChainBridgeCandidatesByEndpoint(candidates, "research-intel-gatekeeper-quarantine-archive-launchservices", "race-toctou:ditto-archive-extraction:privileged-consumer-conversion-lane")
	if len(got) != 1 || got[0].Sink.LeadKey != "race-toctou/ditto-archive-extraction:privileged-consumer-conversion-lane" {
		t.Fatalf("endpoint filter must keep only exact compact source/sink pair, got %+v", got)
	}
}

func TestChainSynthesizeEndpointFilterUsesFullCandidateSet(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLEWORM_CHAIN_GRAPH", filepath.Join(dir, "chain.json"))
	t.Setenv("APPLEWORM_CHAIN_SYNTHESIS_RESPONSE", `{
  "bridges": [{
    "source_lead_key": "target-gatekeeper-source",
    "sink_lead_key": "target-ditto-sink",
    "hypothesis": "Drive the exact Gatekeeper source into the exact ditto sink.",
    "target": "Gatekeeper quarantine -> ditto archive extraction",
    "boundary": "distinct Apple consumer receives attacker-controlled archive input",
    "probe": "capture distinct-victim unified log and protected readback",
    "required_artifact": "distinct victim log plus protected readback or Target Flag",
    "reject_if": "only return code changes or either component fires alone",
    "skill": "feedback-loop-optimizer",
    "reward_ceiling_usd": 500000,
    "confidence": 80
  }]
}`)
	nodes := []chainNode{
		{
			LeadKey:       "target-gatekeeper-source",
			Surface:       "Gatekeeper quarantine",
			Strategy:      "nested ditto archive delivery",
			Stage:         "delivery-boundary",
			Artifact:      "quarantine propagation",
			RewardCeiling: 100000,
			Status:        "open",
		},
		{
			LeadKey:       "target-ditto-sink",
			Surface:       "ditto archive extraction",
			Strategy:      "privileged consumer conversion lane",
			Stage:         "controlled-primitive",
			Artifact:      "controlled write primitive",
			RewardCeiling: 250000,
			Status:        "open",
		},
	}
	for i := 0; i < 24; i++ {
		nodes = append(nodes,
			chainNode{
				LeadKey:       fmt.Sprintf("distractor-source-%02d", i),
				Surface:       "backupd App Sandbox XPC broker",
				Strategy:      "sandbox xpc attacker public trigger input",
				Stage:         "sandbox-foothold",
				Artifact:      "denied baseline plus broker reachability",
				RewardCeiling: 500000,
				Status:        "open",
			},
			chainNode{
				LeadKey:       fmt.Sprintf("distractor-sink-%02d", i),
				Surface:       "kernel root target flag parser",
				Strategy:      "kernel root arbitrary write target flag crash",
				Stage:         "controlled-primitive",
				Artifact:      "target flag primitive",
				RewardCeiling: 500000,
				Status:        "open",
			},
		)
	}
	nodes = typeChainFixtureNodes(nodes, "target-gatekeeper-source", "target-ditto-sink")
	saveChainGraph(chainGraph{Version: 1, Nodes: nodes})

	out := captureStdout(t, func() {
		cmdChainSynthesize([]string{"-dry-run", "-json", "-source", "target-gatekeeper-source", "-sink", "target-ditto-sink"})
	})
	var bridges []chainBridge
	if err := json.Unmarshal([]byte(out), &bridges); err != nil {
		t.Fatalf("decode synthesize output: %v\n%s", err, out)
	}
	if len(bridges) != 1 || bridges[0].SourceLeadKey != "target-gatekeeper-source" || bridges[0].SinkLeadKey != "target-ditto-sink" {
		t.Fatalf("endpoint-targeted synthesize must not lose requested pair behind distractor window: %+v", bridges)
	}
}

func TestChainBridgeCandidatesSkipPseudoBridgeComponents(t *testing.T) {
	nodes := []chainNode{
		{
			LeadKey:       "backupd-appsandbox-xpc",
			Surface:       "backupd com.apple.backupd.sandbox.xpc",
			Strategy:      "App Sandbox reaches root disk image attach",
			Stage:         "sandbox-foothold",
			Artifact:      "denied baseline plus backupd ResultCode",
			RewardCeiling: 100000,
			Status:        "open",
		},
		{
			LeadKey:       "hfs-parser-control",
			Surface:       "HFS filesystem parser",
			Strategy:      "kernel/root filesystem parser controlled read target flag",
			Stage:         "controlled-primitive",
			Artifact:      "parser crash/control",
			RewardCeiling: 250000,
			Status:        "open",
		},
		{
			LeadKey:       "bridge-backupd-iohid",
			Surface:       "chain-bridge",
			Strategy:      "synthetic bridge row from backupd into IOHID",
			Stage:         "bridge-hunt",
			Artifact:      "queue row",
			RewardCeiling: 250000,
			Status:        "open",
		},
		{
			LeadKey:       "yield:chain-bridge:retry-gate-check",
			Surface:       "verify-gate",
			Strategy:      "transient bridge retry gate",
			Stage:         "bridge-hunt",
			Artifact:      "queue row",
			RewardCeiling: 250000,
			Status:        "open",
		},
		{
			LeadKey:       "chain-synthesis:backupd-appsandbox-xpc:hfs-parser-control",
			Surface:       "backupd to HFS synthesized chain",
			Strategy:      "bridge-synthesis",
			Stage:         "validated-primitive",
			Artifact:      "hold",
			RewardCeiling: 250000,
			Status:        "open",
		},
		{
			LeadKey:       "chain-synthesis-backupd-hfs-legacy",
			Surface:       "legacy synthesized chain alias",
			Strategy:      "bridge-synthesis",
			Stage:         "validated-primitive",
			Artifact:      "hold",
			RewardCeiling: 250000,
			Status:        "open",
		},
		{
			LeadKey:       "chain_synthesis_backupd_hfs_legacy",
			Surface:       "legacy underscored synthesized chain alias",
			Strategy:      "bridge-synthesis",
			Stage:         "validated-primitive",
			Artifact:      "hold",
			RewardCeiling: 250000,
			Status:        "open",
		},
	}

	nodes = typeChainFixtureNodes(nodes, "backupd-appsandbox-xpc", "hfs-parser-control")
	candidates := chainBridgeCandidates(nodes, 20)
	if len(candidates) == 0 {
		t.Fatalf("expected at least one real bridge candidate")
	}
	realPair := false
	for _, candidate := range candidates {
		if chainNodeIsChainBridgePseudoComponent(candidate.Source) || chainNodeIsChainBridgePseudoComponent(candidate.Sink) {
			t.Fatalf("pseudo chain bridge component leaked into candidate: %+v", candidate)
		}
		if strings.HasPrefix(candidate.Source.LeadKey, "chain-synthesis") || strings.HasPrefix(candidate.Source.LeadKey, "chain_synthesis") ||
			strings.HasPrefix(candidate.Sink.LeadKey, "chain-synthesis") || strings.HasPrefix(candidate.Sink.LeadKey, "chain_synthesis") {
			t.Fatalf("synthesis-only planning row leaked into candidate: %+v", candidate)
		}
		if candidate.Source.LeadKey == "backupd-appsandbox-xpc" && candidate.Sink.LeadKey == "hfs-parser-control" {
			realPair = true
		}
	}
	if !realPair {
		t.Fatalf("real backupd/HFS candidate missing: %+v", candidates)
	}
}

func TestChainBridgeYieldNextSurfacesSynthesizedBridge(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-15","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
	  "version": 1,
	  "updated_at": "2026-07-15T00:00:00Z",
	  "nodes": [],
	  "bridges": [{
	    "bridge_key": "bridge-backupd-hfs",
	    "source_lead_key": "backupd-appsandbox-xpc",
	    "sink_lead_key": "hfs-parser-control",
	    "related_lead_keys": ["backupd-appsandbox-xpc", "hfs-parser-control"],
	    "hypothesis": "Bridge backupd attach into HFS parser sink.",
	    "target": "backupd App Sandbox XPC to HFS parser",
	    "boundary": "sandboxed app input reaches distinct root disk-image consumers",
	    "probe": "capture unified log diskimagesiod/diskarbitrationd/hfs probe",
	    "required_artifact": "unified log lines showing distinct root diskimagesiod/diskarbitrationd/hfs side effect",
	    "reject_if": "ResultCode 0 without disk image side effect",
	    "skill": "crash-to-controlled-primitive",
	    "reward_ceiling_usd": 250000,
	    "confidence": 80,
	    "status": "open",
	    "source": "claude",
	    "model": "claude-opus-4-8",
	    "updated_at": "2026-07-15T00:00:00Z"
	  }]
	}`)
	typeChainFixtureBridgeEndpoints(t, filepath.Join(dir, "chain.json"))
	items := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	if len(items) == 0 {
		t.Fatalf("expected chain bridge yield item")
	}
	if items[0].Kind != "chain-bridge" {
		t.Fatalf("top kind=%q, want chain-bridge; items=%+v", items[0].Kind, items)
	}
	if items[0].LeadKey != "bridge-backupd-hfs" || !strings.Contains(items[0].Why, "source=backupd-appsandbox-xpc") {
		t.Fatalf("unexpected bridge item: %+v", items[0])
	}
}

func TestChainBridgeYieldNextSkipsPseudoBridgeEndpoints(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-18","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
	"version": 1,
	"updated_at": "2026-07-18T00:00:00Z",
	"nodes": [{
		"lead_key": "bridge-backupd-iohid",
		"surface": "chain-bridge",
		"strategy": "synthetic bridge row from backupd into IOHID",
		"stage": "bridge-hunt",
		"artifact": "queue row",
		"current_tier": "C",
		"target_tier": "A",
		"reward_ceiling_usd": 250000,
		"next_upgrade": "retry bridge",
		"status": "open",
		"source": "chain-bridge",
		"updated_at": "2026-07-18T00:00:00Z"
	}, {
		"lead_key": "backupd-appsandbox-xpc",
		"surface": "backupd com.apple.backupd.sandbox.xpc",
		"strategy": "App Sandbox reaches root disk image attach",
		"stage": "sandbox-foothold",
		"artifact": "denied baseline plus backupd ResultCode",
		"current_tier": "C",
		"target_tier": "B",
		"reward_ceiling_usd": 100000,
		"next_upgrade": "bridge into parser sink",
		"status": "open",
		"source": "manual",
		"updated_at": "2026-07-18T00:00:00Z"
	}, {
		"lead_key": "hfs-parser-control",
		"surface": "HFS filesystem parser",
		"strategy": "kernel/root filesystem parser controlled read target flag",
		"stage": "controlled-primitive",
		"artifact": "parser crash/control",
		"current_tier": "C",
		"target_tier": "A",
		"reward_ceiling_usd": 250000,
		"next_upgrade": "prove victim-side Target Flag",
		"status": "open",
		"source": "manual",
		"updated_at": "2026-07-18T00:00:00Z"
	}],
	"bridges": [{
		"bridge_key": "bridge-bridge-backupd-iohid-hfs",
		"source_lead_key": "bridge-backupd-iohid",
		"sink_lead_key": "hfs-parser-control",
		"related_lead_keys": ["bridge-backupd-iohid", "hfs-parser-control"],
		"hypothesis": "Bad bridge-of-bridge row.",
		"target": "chain bridge to HFS parser",
		"boundary": "synthetic bridge endpoint",
		"probe": "run bad bridge probe",
		"required_artifact": "one distinct victim protected readback",
		"reject_if": "return code only",
		"skill": "lead-bridge",
		"reward_ceiling_usd": 250000,
		"confidence": 95,
		"status": "open"
	}, {
		"bridge_key": "bridge-backupd-hfs",
		"source_lead_key": "backupd-appsandbox-xpc",
		"sink_lead_key": "hfs-parser-control",
		"related_lead_keys": ["backupd-appsandbox-xpc", "hfs-parser-control"],
		"hypothesis": "Real cross-component bridge.",
		"target": "backupd App Sandbox XPC to HFS parser",
		"boundary": "sandboxed app input reaches distinct root disk-image consumers",
		"probe": "run real bridge probe",
		"required_artifact": "one distinct victim protected readback",
		"reject_if": "return code only",
		"skill": "lead-bridge",
		"reward_ceiling_usd": 250000,
		"confidence": 95,
		"status": "open"
	}]
}`)
	typeChainFixtureBridgeEndpoints(t, filepath.Join(dir, "chain.json"))

	items := yieldNextItems(yieldNextOptions{Limit: 10, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	realFound := false
	for _, item := range items {
		if item.Kind != "chain-bridge" {
			continue
		}
		if item.LeadKey == "bridge-bridge-backupd-iohid-hfs" {
			t.Fatalf("pseudo bridge endpoint leaked into yield queue: %+v", items)
		}
		if item.LeadKey == "bridge-backupd-hfs" {
			realFound = true
		}
	}
	if !realFound {
		t.Fatalf("real bridge missing from yield queue: %+v", items)
	}
}

func TestChainBridgeYieldNextDedupesReciprocalPair(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-16","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
		"version": 1,
		"updated_at": "2026-07-16T00:00:00Z",
		"nodes": [],
		"bridges": [{
			"bridge_key": "bridge-a-b",
			"source_lead_key": "quicklook-fda-boundary",
			"sink_lead_key": "quicklook-fda-sandbox",
			"related_lead_keys": ["quicklook-fda-boundary", "quicklook-fda-sandbox"],
			"target": "QuickLook bridge",
			"probe": "run bridge probe",
			"required_artifact": "one distinct victim protected readback",
			"reject_if": "return code only",
			"reward_ceiling_usd": 250000,
			"confidence": 80,
			"status": "open"
		}, {
			"bridge_key": "bridge-b-a",
			"source_lead_key": "quicklook-fda-sandbox",
			"sink_lead_key": "quicklook-fda-boundary",
			"related_lead_keys": ["quicklook-fda-sandbox", "quicklook-fda-boundary"],
			"target": "QuickLook reciprocal bridge",
			"probe": "run reciprocal bridge probe",
			"required_artifact": "one distinct victim protected readback",
			"reject_if": "return code only",
			"reward_ceiling_usd": 250000,
			"confidence": 80,
			"status": "open"
		}, {
			"bridge_key": "bridge-a-b-alt",
			"source_lead_key": "quicklook-fda-boundary",
			"sink_lead_key": "quicklook-fda-sandbox",
			"related_lead_keys": ["quicklook-fda-boundary", "quicklook-fda-sandbox"],
			"target": "QuickLook alternate bridge",
			"probe": "run alternate bridge probe",
			"required_artifact": "one Target Flag capture from the same victim path",
			"reject_if": "return code only",
			"reward_ceiling_usd": 250000,
			"confidence": 75,
			"status": "open"
		}]
	}`)
	typeChainFixtureBridgeEndpoints(t, filepath.Join(dir, "chain.json"))

	items := yieldNextItems(yieldNextOptions{Limit: 10, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	got := countYieldItems(items, func(item yieldNextItem) bool { return item.Kind == "chain-bridge" })
	if got != 2 {
		t.Fatalf("chain-bridge count=%d, want reciprocal pair deduped but alternate artifact retained; items=%+v", got, items)
	}
	if !yieldNextHasLead(items, "chain-bridge", "bridge-a-b") {
		t.Fatalf("items=%+v, want first bridge retained", items)
	}
	if yieldNextHasLead(items, "chain-bridge", "bridge-b-a") {
		t.Fatalf("items=%+v, reciprocal bridge should be deduped", items)
	}
	if !yieldNextHasLead(items, "chain-bridge", "bridge-a-b-alt") {
		t.Fatalf("items=%+v, distinct artifact bridge should remain", items)
	}
}

func TestChainBridgeYieldNextSkipsSameEndpointAliasBridge(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-18","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
  "version": 1,
  "updated_at": "2026-07-18T00:00:00Z",
  "nodes": [],
  "bridges": [{
    "bridge_key": "bridge-iokit-self-alias",
    "source_lead_key": "iokit:IOHIDFamily:app-sandbox-device-hid-setreport-oob-log",
    "sink_lead_key": "leak|iokit:iohidfamily|app-sandbox-device-hid-setreport-oob-log",
    "related_lead_keys": ["iokit:IOHIDFamily:app-sandbox-device-hid-setreport-oob-log", "leak|iokit:iohidfamily|app-sandbox-device-hid-setreport-oob-log"],
    "hypothesis": "Bad self-bridge over the same IOHIDFamily primitive.",
    "target": "iokit:IOHIDFamily -> iokit:IOHIDFamily",
    "boundary": "same endpoint alias",
    "probe": "run self bridge probe",
    "required_artifact": "one distinct victim protected readback",
    "reject_if": "return code only",
    "skill": "sideeffect-to-impact-upgrade",
    "reward_ceiling_usd": 500000,
    "confidence": 95,
    "status": "open"
  }, {
    "bridge_key": "bridge-quicklook-self-surface",
    "source_lead_key": "QuickLook thumbnail -> ImageIOXPCService OOP decode:accepted-data-delivery",
    "sink_lead_key": "QuickLook thumbnail -> ImageIOXPCService OOP decode:live-oop-victim-observation",
    "related_lead_keys": ["QuickLook thumbnail -> ImageIOXPCService OOP decode:accepted-data-delivery", "QuickLook thumbnail -> ImageIOXPCService OOP decode:live-oop-victim-observation"],
    "hypothesis": "Bad same-surface observation bridge.",
    "target": "QuickLook thumbnail -> ImageIOXPCService OOP decode -> QuickLook thumbnail -> ImageIOXPCService OOP decode",
    "boundary": "same surface",
    "probe": "run self surface bridge probe",
    "required_artifact": "one distinct victim protected readback",
    "reject_if": "return code only",
    "skill": "push-harder",
    "reward_ceiling_usd": 100000,
    "confidence": 95,
    "status": "open"
  }, {
    "bridge_key": "bridge-backupd-hfs",
    "source_lead_key": "backupd-appsandbox-xpc",
    "sink_lead_key": "hfs-parser-control",
    "related_lead_keys": ["backupd-appsandbox-xpc", "hfs-parser-control"],
    "hypothesis": "Real cross-component bridge.",
    "target": "backupd App Sandbox XPC to HFS parser",
    "boundary": "sandboxed app input reaches distinct root disk-image consumers",
    "probe": "capture disk image parser side effect",
    "required_artifact": "unified log lines showing distinct root diskimagesiod/diskarbitrationd/hfs side effect",
    "reject_if": "ResultCode 0 without disk image side effect",
    "skill": "crash-to-controlled-primitive",
    "reward_ceiling_usd": 250000,
    "confidence": 80,
    "status": "open"
  }]
}`)
	typeChainFixtureBridgeEndpoints(t, filepath.Join(dir, "chain.json"))
	items := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	if yieldNextHasLead(items, "chain-bridge", "bridge-iokit-self-alias") {
		t.Fatalf("same endpoint alias bridge surfaced: %+v", items)
	}
	if yieldNextHasLead(items, "chain-bridge", "bridge-quicklook-self-surface") {
		t.Fatalf("same surface bridge surfaced: %+v", items)
	}
	if !yieldNextHasLead(items, "chain-bridge", "bridge-backupd-hfs") {
		t.Fatalf("real cross-component bridge was lost: %+v", items)
	}
}

func TestChainBridgeCandidatesSkipSameEndpointAliases(t *testing.T) {
	quickLookNodes := []chainNode{
		{
			LeadKey:       "QuickLook thumbnail -> ImageIOXPCService OOP decode:accepted-data-delivery",
			Surface:       "QuickLook thumbnail -> ImageIOXPCService OOP decode",
			Strategy:      "accepted-data-delivery",
			Stage:         "race-primitive",
			Artifact:      "attacker input reaches ImageIOXPCService",
			RewardCeiling: 100000,
			Status:        "open",
		},
		{
			LeadKey:       "QuickLook thumbnail -> ImageIOXPCService OOP decode:live-oop-victim-observation",
			Surface:       "QuickLook thumbnail -> ImageIOXPCService OOP decode",
			Strategy:      "live-oop-victim-observation",
			Stage:         "race-primitive",
			Artifact:      "same ImageIOXPCService victim observed",
			RewardCeiling: 100000,
			Status:        "open",
		},
	}
	if candidates := chainBridgeCandidates(quickLookNodes, 10); len(candidates) != 0 {
		t.Fatalf("same QuickLook surface pair generated bridge candidates: %+v", candidates)
	}

	iokitNodes := []chainNode{
		{
			LeadKey:       "iokit:IOHIDFamily:app-sandbox-device-hid-setreport-oob-log",
			Surface:       "iokit:IOHIDFamily",
			Strategy:      "app sandbox device.hid setReport OOB log delivery",
			Stage:         "sandbox-foothold",
			Artifact:      "attacker input reaches kernel log path",
			RewardCeiling: 500000,
			Status:        "open",
		},
		{
			LeadKey:       "leak|iokit:iohidfamily|app-sandbox-device-hid-setreport-oob-log",
			Surface:       "iokit:IOHIDFamily",
			Strategy:      "kernel OOB setReport primitive",
			Stage:         "kernel-primitive",
			Artifact:      "kernel OOB log side effect",
			RewardCeiling: 500000,
			Status:        "open",
		},
	}
	if candidates := chainBridgeCandidates(iokitNodes, 10); len(candidates) != 0 {
		t.Fatalf("same IOHIDFamily endpoint alias pair generated bridge candidates: %+v", candidates)
	}
}

func TestChainBridgeYieldNextSkipsTerminalEndpointBridge(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-18","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
  "version": 1,
  "updated_at": "2026-07-18T00:00:00Z",
  "nodes": [{
    "lead_key": "leak|backupd rawxpcdispatcher (com.apple.backupd.sandbox.xpc)|xpc-confused-deputy-stat",
    "surface": "backupd RawXPCDispatcher (com.apple.backupd.sandbox.xpc)",
    "status": "walled"
  }, {
    "lead_key": "hfs-parser-control",
    "surface": "HFS filesystem parser",
    "status": "open"
  }, {
    "lead_key": "backupd-appsandbox-xpc",
    "surface": "backupd com.apple.backupd.sandbox.xpc",
    "status": "open"
  }],
  "bridges": [{
    "bridge_key": "bridge-walled-backupd-iohid",
    "source_lead_key": "leak|backupd rawxpcdispatcher (com.apple.backupd.sandbox.xpc)|xpc-confused-deputy-stat",
    "sink_lead_key": "leak|iokit:iohidfamily|app-sandbox-device-hid-setreport-oob-log",
    "hypothesis": "Bad bridge from terminal backupd row.",
    "target": "backupd RawXPCDispatcher -> iokit:IOHIDFamily",
    "boundary": "terminal endpoint",
    "probe": "run dead bridge probe",
    "required_artifact": "one distinct victim protected readback",
    "reject_if": "return code only",
    "skill": "xpc-lifetime-confusion",
    "reward_ceiling_usd": 500000,
    "confidence": 95,
    "status": "open"
  }, {
    "bridge_key": "bridge-backupd-hfs",
    "source_lead_key": "backupd-appsandbox-xpc",
    "sink_lead_key": "hfs-parser-control",
    "hypothesis": "Real open endpoint bridge.",
    "target": "backupd App Sandbox XPC to HFS parser",
    "boundary": "sandboxed app input reaches distinct root disk-image consumers",
    "probe": "capture disk image parser side effect",
    "required_artifact": "unified log lines showing distinct root diskimagesiod/diskarbitrationd/hfs side effect",
    "reject_if": "ResultCode 0 without disk image side effect",
    "skill": "crash-to-controlled-primitive",
    "reward_ceiling_usd": 250000,
    "confidence": 80,
    "status": "open"
  }]
}`)
	typeChainFixtureBridgeEndpoints(t, filepath.Join(dir, "chain.json"))
	items := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	if yieldNextHasLead(items, "chain-bridge", "bridge-walled-backupd-iohid") {
		t.Fatalf("bridge with terminal endpoint surfaced: %+v", items)
	}
	if !yieldNextHasLead(items, "chain-bridge", "bridge-backupd-hfs") {
		t.Fatalf("open endpoint bridge was lost: %+v", items)
	}
}

func TestChainBridgeYieldNextCoolsRecentNoProgressFeedback(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-15","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
  "version": 1,
  "updated_at": "2026-07-15T00:00:00Z",
  "nodes": [],
  "bridges": [{
    "bridge_key": "bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox",
    "source_lead_key": "quicklook-hydrarenderingservice-fda-file-read-shared-boundary",
    "sink_lead_key": "quicklook-hydrarenderingservice-fda-file-read-shared-sandbox",
    "related_lead_keys": ["quicklook-hydrarenderingservice-fda-file-read-shared-boundary", "quicklook-hydrarenderingservice-fda-file-read-shared-sandbox"],
    "hypothesis": "QuickLook HydraRenderingService shared sandbox bridge may convert file-read into protected bytes.",
    "target": "QuickLook HydraRenderingService FDA bridge",
    "boundary": "SIP-on GUI QuickLook shared serialization boundary",
    "probe": "run hydra bridge probe",
    "required_artifact": "distinct QuickLook/Hydra protected bytes",
    "reject_if": "SIP-off or stopped guest only",
    "skill": "lead-bridge",
    "reward_ceiling_usd": 250000,
    "confidence": 95,
    "status": "open"
  }, {
    "bridge_key": "bridge-packagekit-target-flag",
    "source_lead_key": "packagekit-core-shove",
    "sink_lead_key": "packagekit-root-launchdaemon",
    "related_lead_keys": ["packagekit-core-shove", "packagekit-root-launchdaemon"],
    "hypothesis": "PackageKit LPE bridge needs Target Flag completion.",
    "target": "PackageKit Target Flag bridge",
    "boundary": "unprivileged package install to root execution",
    "probe": "run packagekit target flag probe",
    "required_artifact": "commpage-user Target Flag capture",
    "reject_if": "not-applicable Target Flag",
    "skill": "apple-target-flags",
    "reward_ceiling_usd": 250000,
    "confidence": 70,
    "status": "open"
  }]
}`)
	typeChainFixtureBridgeEndpoints(t, filepath.Join(dir, "chain.json"))
	blockedLead := "bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox"
	recordYieldNextFeedbackAction(t, "bridge-feedback-action", blockedLead)
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID:           "bridge-feedback-action",
		Kind:         "observation",
		Lead:         blockedLead,
		Target:       "QuickLook HydraRenderingService FDA bridge",
		Boundary:     "SIP-on GUI QuickLook shared serialization boundary",
		Outcome:      "hold",
		OracleResult: "25F84 SIP disabled; TART_ROOT_WRITABLE_RC=1; SIP-on guest stopped; payloads=0 victims=0 protected_bytes=0",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "retry only after writable shared serialization root or running SIP-on GUI guest delta",
	}); err != nil {
		t.Fatal(err)
	}

	items := yieldNextItems(yieldNextOptions{Limit: 10, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	var bridges []yieldNextItem
	for _, item := range items {
		if item.Kind == "chain-bridge" {
			bridges = append(bridges, item)
		}
	}
	if len(bridges) != 2 {
		t.Fatalf("chain bridges=%d, want 2: %+v", len(bridges), items)
	}
	if bridges[0].LeadKey != "bridge-packagekit-target-flag" {
		t.Fatalf("top chain bridge=%q, want fresh PackageKit bridge; bridges=%+v", bridges[0].LeadKey, bridges)
	}
	var blocked yieldNextItem
	for _, item := range bridges {
		if item.LeadKey == blockedLead {
			blocked = item
			break
		}
	}
	if blocked.LeadKey == "" {
		t.Fatalf("blocked bridge missing from queue: %+v", bridges)
	}
	if blocked.Priority >= bridges[0].Priority {
		t.Fatalf("blocked priority=%d should fall behind fresh priority=%d", blocked.Priority, bridges[0].Priority)
	}
	if blocked.Status != "routed-no-progress" || !strings.Contains(blocked.StatusNote, "transient-infra") {
		t.Fatalf("blocked status=%q note=%q, want structured routed no-progress status", blocked.Status, blocked.StatusNote)
	}
	if !strings.Contains(blocked.Why, "recent bridge-level no-progress") {
		t.Fatalf("blocked why missing cooldown reason: %q", blocked.Why)
	}
	if strings.Contains(blocked.NextCommand, "run hydra bridge probe") || !strings.Contains(blocked.NextCommand, "chain compose -search") {
		t.Fatalf("blocked next command should pivot to compose instead of probe: %q", blocked.NextCommand)
	}
}

func TestYieldNextQueuesChainSynthesisWhenComponentsLackBridge(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-15","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
	  "version": 1,
	  "updated_at": "2026-07-15T00:00:00Z",
	  "nodes": [{
	    "lead_key": "backupd-appsandbox-xpc",
	    "surface": "backupd com.apple.backupd.sandbox.xpc",
	    "strategy": "App Sandbox reaches root disk image attach",
	    "stage": "sandbox-foothold",
	    "artifact": "denied baseline plus backupd ResultCode",
	    "reward_ceiling_usd": 100000,
	    "next_upgrade": "chain to parser sink",
	    "status": "open",
	    "source": "test",
	    "updated_at": "2026-07-15T00:00:00Z"
	  }, {
	    "lead_key": "hfs-parser-control",
	    "surface": "HFS filesystem parser",
	    "strategy": "kernel/root filesystem parser control",
	    "stage": "controlled-primitive",
	    "artifact": "parser crash/control",
	    "reward_ceiling_usd": 250000,
	    "next_upgrade": "real delivery path",
	    "status": "open",
	    "source": "test",
	    "updated_at": "2026-07-15T00:00:00Z"
	  }]
	}`)
	typeChainFixtureNodeRoles(t, filepath.Join(dir, "chain.json"), []string{"backupd-appsandbox-xpc"}, []string{"hfs-parser-control"})
	items := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	if len(items) == 0 || items[0].Kind != "chain-synthesis" {
		t.Fatalf("items=%+v, want chain-synthesis first", items)
	}
	if !strings.Contains(items[0].NextCommand, "chain synthesize") {
		t.Fatalf("next command=%q, want chain synthesize", items[0].NextCommand)
	}
}

func TestYieldNextChainSynthesisIgnoresInfrastructureNodes(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-18","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{
  "version": 1,
  "updated_at": "2026-07-18T00:00:00Z",
  "nodes": [{
    "lead_key": "diskimages-rootcopy",
    "surface": "DiskImages2 rootcopy broker",
    "strategy": "sandbox confused deputy",
    "stage": "sandbox-foothold",
    "artifact": "rootcopy reach artifact",
    "reward_ceiling_usd": 100000,
    "next_upgrade": "chain to parser sink",
    "status": "open",
    "source": "test",
    "updated_at": "2026-07-18T00:00:00Z"
  }, {
    "lead_key": "infra-blocker:meta-evolve",
    "surface": "APPLEWORM feedback transient-infra blocker",
    "strategy": "infrastructure-repair",
    "stage": "loop-health",
    "artifact": "feedback ledger repair",
    "reward_ceiling_usd": 100000,
    "next_upgrade": "fix feedback accounting",
    "status": "open",
    "source": "test",
    "updated_at": "2026-07-18T00:00:00Z"
  }, {
    "lead_key": "hfs-parser-control",
    "surface": "HFS filesystem parser",
    "strategy": "kernel/root filesystem parser control",
    "stage": "controlled-primitive",
    "artifact": "parser crash/control",
    "reward_ceiling_usd": 250000,
    "next_upgrade": "real delivery path",
    "status": "open",
    "source": "test",
    "updated_at": "2026-07-18T00:00:00Z"
  }]
}`)
	typeChainFixtureNodeRoles(t, filepath.Join(dir, "chain.json"), []string{"diskimages-rootcopy"}, []string{"hfs-parser-control"})
	items := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	if len(items) == 0 || items[0].Kind != "chain-synthesis" {
		t.Fatalf("items=%+v, want real chain-synthesis", items)
	}
	for _, key := range items[0].RelatedLeadKeys {
		if strings.Contains(key, "infra-blocker") || strings.Contains(key, "meta-evolve") {
			t.Fatalf("infrastructure node leaked into chain synthesis: %+v", items[0])
		}
	}
	if !strings.Contains(items[0].LeadKey, "diskimages-rootcopy") || !strings.Contains(items[0].LeadKey, "hfs-parser-control") {
		t.Fatalf("chain synthesis should use real vuln nodes, got %+v", items[0])
	}
}

func TestCoolNoProgressChainCompositionsMovesStaleLaneBelowFresh(t *testing.T) {
	rows := []chainComposition{
		{LeadKey: "stale-high", RecommendedLane: "stale-lane", RewardCeilingUSD: 1000000},
		{LeadKey: "fresh-low", RecommendedLane: "fresh-lane", RewardCeilingUSD: 100000},
	}
	records := []learning.FeedbackRecord{
		{
			Kind:         "observation",
			Target:       "stale-lane",
			Outcome:      "hold",
			FailureClass: "transient-infra",
			NextAction:   "retry-later",
			Input:        "yield-plan harness -lane stale-lane",
			MemoryWrite:  "observe hold transient-infra",
		},
		{
			Kind:         "observation",
			Target:       "stale-lane",
			Outcome:      "rejected",
			FailureClass: "no-distinct-victim",
			NextAction:   "retry-later",
			Input:        "yield-plan harness -lane stale-lane",
			MemoryWrite:  "observe rejected no-distinct-victim",
		},
	}

	got := coolNoProgressChainCompositions(rows, records)
	if got[0].LeadKey != "fresh-low" {
		t.Fatalf("top=%q, want fresh lane before stale high-reward lane: %+v", got[0].LeadKey, got)
	}
	if got[1].CoolingReason == "" || !strings.Contains(got[1].CoolingReason, "stale-lane") {
		t.Fatalf("cooled row missing reason: %+v", got[1])
	}
}

func TestChainNodeMatchesEscalationWithLeakPrefixAlias(t *testing.T) {
	node := chainNode{LeadKey: "leak|sideeffect:tcc|corewlan-config-gps-history"}
	esc := learning.Escalation{LeadKey: "sideeffect-tcc-corewlan-config-gps-history"}
	if !chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("expected chain lead %q to match escalation %q", node.LeadKey, esc.LeadKey)
	}
}

func TestChainNodeMatchesEscalationWithStructuredSCSITaskAlias(t *testing.T) {
	node := chainNode{LeadKey: "iokit-scsitaskuserclient:", Surface: "iokit-scsitaskuserclient"}
	esc := learning.Escalation{LeadKey: "pac:SCSITaskUserClient:", Surface: "pac:SCSITaskUserClient"}
	if !chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("expected SCSITask aliases to match: node=%q esc=%q", node.LeadKey, esc.LeadKey)
	}
}

func TestChainNodeSCSITaskAliasDoesNotMatchUnrelatedIOKit(t *testing.T) {
	node := chainNode{LeadKey: "iokit-applejpegdriver-userclient-kernel-codec", Surface: "AppleJPEGDriverUserClient"}
	esc := learning.Escalation{LeadKey: "pac:SCSITaskUserClient:", Surface: "pac:SCSITaskUserClient"}
	if chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("unrelated IOKit row matched SCSITask escalation")
	}
}

func TestChainNodeMatchesEscalationWithStructuredBrowserWebContentAlias(t *testing.T) {
	node := chainNode{
		LeadKey:  "Safari/WebKit/WebContent/GPU/broker:bounty-ranked",
		Surface:  "Safari/WebKit/WebContent/GPU/broker",
		Strategy: "bounty-ranked",
	}
	esc := learning.Escalation{
		LeadKey: "browser:WebContent:broker-pivot",
		Surface: "browser:WebContent",
	}
	if !chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("expected browser WebContent prerequisite aliases to match: node=%q esc=%q", node.LeadKey, esc.LeadKey)
	}
}

func TestChainNodeBrowserWebContentAliasDoesNotMatchOtherBrowserProcesses(t *testing.T) {
	node := chainNode{
		LeadKey:  "Safari/WebKit/WebContent/GPU/broker:bounty-ranked",
		Surface:  "Safari/WebKit/WebContent/GPU/broker",
		Strategy: "bounty-ranked",
	}
	esc := learning.Escalation{
		LeadKey: "browser:NetworkProcess:exploit-escalation",
		Surface: "browser:NetworkProcess",
	}
	if chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("WebContent prerequisite alias matched unrelated browser process")
	}
}

func TestChainNodeBrowserWebContentAliasDoesNotMatchFreshGPUResearch(t *testing.T) {
	node := chainNode{
		LeadKey:  "research-intel-webkit-gpu-process-ipc-sandbox-hop",
		Surface:  "WebKit GPUProcess IPC",
		Strategy: "browser-sandbox-chain",
	}
	esc := learning.Escalation{
		LeadKey: "browser:WebContent:broker-pivot",
		Surface: "browser:WebContent",
	}
	if chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("WebContent prerequisite alias matched fresh GPUProcess research row")
	}
}

func TestComposeChainNodesSkipsStructuredSCSITaskAliasWhenSiblingWalled(t *testing.T) {
	nodes := []chainNode{{
		LeadKey:       "iokit-scsitaskuserclient:",
		Surface:       "iokit-scsitaskuserclient",
		Stage:         "race-primitive",
		Artifact:      "hold",
		CurrentTier:   "D",
		TargetTier:    "B",
		RewardCeiling: 100000,
		Status:        "open",
		NextUpgrade:   "kernel primitive -> PAC/data-only impact -> Target Flag",
	}}
	lanes := []yieldLane{{
		ID:               "kernel-pac-escalation-lane",
		RewardCeilingUSD: 2000000,
		Skill:            "pac-dataonly-escalation",
		MatchAny:         []string{"kernel", "pac"},
		NextUpgrade:      "kernel primitive -> PAC/data-only impact -> Target Flag",
	}}
	rows := composeChainNodesWithOptions(nodes, lanes, 0, yieldNextOptions{
		walledEscalations: []learning.Escalation{{
			LeadKey:    "pac:SCSITaskUserClient:",
			Surface:    "pac:SCSITaskUserClient",
			Status:     learning.StatusWalled,
			WallReason: "hard_wall:SCSITaskUserClient immutable structureInput",
		}},
		ledgersLoaded: true,
	})
	if len(rows) != 0 {
		t.Fatalf("SCSITask alias emitted rows despite walled sibling: %+v", rows)
	}
}

func TestComposeChainNodesSkipsBrowserWebContentAliasWhenSiblingWalled(t *testing.T) {
	nodes := []chainNode{{
		LeadKey:       "Safari/WebKit/WebContent/GPU/broker:bounty-ranked",
		Surface:       "Safari/WebKit/WebContent/GPU/broker",
		Strategy:      "bounty-ranked",
		Stage:         "race-primitive",
		Artifact:      "hold",
		CurrentTier:   "D",
		TargetTier:    "B",
		RewardCeiling: 100000,
		Status:        "open",
		NextUpgrade:   "Safari/WebContent victim artifact, not shell-only JSC",
	}}
	lanes := []yieldLane{{
		ID:               "browser-chain-lane",
		RewardCeilingUSD: 1000000,
		Skill:            "browser-sandbox-chain",
		MatchAny:         []string{"safari", "webcontent"},
		NextUpgrade:      "Safari/WebContent victim artifact, not shell-only JSC",
	}}
	rows := composeChainNodesWithOptions(nodes, lanes, 0, yieldNextOptions{
		walledEscalations: []learning.Escalation{{
			LeadKey:    "browser:WebContent:broker-pivot",
			Surface:    "browser:WebContent",
			Status:     learning.StatusWalled,
			WallReason: "hard_wall:no first-stage WebContent memory primitive",
		}},
		ledgersLoaded: true,
	})
	if len(rows) != 0 {
		t.Fatalf("browser WebContent alias emitted rows despite walled sibling: %+v", rows)
	}
}

func TestChainNodeMatchesWalledEscalationBySameSurfaceEvidence(t *testing.T) {
	node := chainNode{
		LeadKey:  "AudioToolbox AudioFile + ImageIO file parse:runtime-trace",
		Surface:  "AudioToolbox AudioFile + ImageIO file parse",
		Strategy: "runtime-trace",
		Evidence: "work/audiofile_df",
	}
	esc := learning.Escalation{
		LeadKey:  "audiofile-mmap-double-fetch-size-flip",
		Surface:  "AudioToolbox AudioFile + ImageIO file parse",
		Evidence: "work/audiofile_df",
	}
	if !chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("same surface/evidence chain row should match walled escalation")
	}
}

func TestChainNodeMissingEvidenceUsesProvidedWalledEscalations(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-result.txt")
	node := chainNode{
		LeadKey:  "AudioToolbox AudioFile + ImageIO file parse:runtime-trace",
		Surface:  "AudioToolbox AudioFile + ImageIO file parse",
		Strategy: "runtime-trace",
		Evidence: missing,
		Status:   "open",
	}
	walled := []learning.Escalation{{
		LeadKey:  "audiofile-mmap-double-fetch-size-flip",
		Surface:  "AudioToolbox AudioFile + ImageIO file parse",
		Evidence: missing,
		Status:   learning.StatusWalled,
	}}
	if chainNodeMissingEvidenceWithWalled(node, walled) {
		t.Fatal("missing evidence backed by provided walled escalation should not be marked stale")
	}
	if !chainNodeMissingEvidenceWithWalled(node, []learning.Escalation{{LeadKey: "other", Status: learning.StatusWalled}}) {
		t.Fatal("missing evidence without matching provided walled escalation should be marked stale")
	}
}

func TestChainNodeDoesNotMatchEscalationOnGenericSurfaceTokensOnly(t *testing.T) {
	node := chainNode{
		LeadKey:  "Apple XPC / Mach system services:bounty-ranked",
		Surface:  "Apple XPC / Mach system services",
		Strategy: "bounty-ranked",
	}
	esc := learning.Escalation{
		LeadKey: "xpc-random-unrelated-wall",
		Surface: "Apple XPC / Mach system services",
	}
	if chainNodeMatchesEscalation(node, esc) {
		t.Fatalf("generic Apple/XPC/Mach tokens must not wall the whole service bucket")
	}
}

func TestStaleExploitStageInputsUseEscalationProgressAndStage(t *testing.T) {
	node := chainNode{
		LeadKey:     "leak|sideeffect:tcc|corewlan-config-gps-history",
		Surface:     "sideeffect:tcc",
		Stage:       "tcc-data",
		Artifact:    "leak",
		NextUpgrade: "advance to controlled primitive or Target Flag",
		Status:      "open",
		UpdatedAt:   "2026-06-06T09:32:35Z",
	}
	progress := time.Now().Add(-24 * time.Hour).Unix()
	esc := learning.Escalation{
		LeadKey:          "sideeffect-tcc-corewlan-config-gps-history",
		Surface:          "sideeffect:tcc",
		Stage:            learning.StageFlag,
		Status:           learning.StatusOpen,
		Evidence:         "submissions/corewlan_gps_sandbox_submission.zip",
		LastProgressUnix: progress,
	}
	text, updatedRaw, updated := staleExploitStageInputs(node, []learning.Escalation{esc})
	if !strings.Contains(text, "target flag captured") {
		t.Fatalf("text=%q, want target flag escalation signal", text)
	}
	if updatedRaw == node.UpdatedAt || updated.Unix() != progress {
		t.Fatalf("updatedRaw=%q updated=%d, want escalation progress %d", updatedRaw, updated.Unix(), progress)
	}
	plan := exploitStagePlanForText(text, node.LeadKey, updatedRaw, updated, 3)
	if plan.Stale {
		t.Fatalf("plan marked stale after recent escalation progress: %+v", plan)
	}
	if plan.Stage != "target-flag" {
		t.Fatalf("stage=%q, want target-flag from escalation state", plan.Stage)
	}
}

func TestStaleExploitStageInputsIgnoreFutureNextUpgrade(t *testing.T) {
	node := chainNode{
		LeadKey:     "leak|sideeffect:tcc|fsevents-historical-home-replay",
		Surface:     "sideeffect:tcc",
		Stage:       "tcc-data",
		Artifact:    "leak",
		NextUpgrade: "chain protected sensitive data, App Sandbox escape, kernel primitive",
		Status:      "open",
		UpdatedAt:   "2026-06-06T09:32:35Z",
	}
	text, updatedRaw, updated := staleExploitStageInputs(node, nil)
	if strings.Contains(strings.ToLower(text), "sandbox escape") {
		t.Fatalf("stage text includes future next_upgrade: %q", text)
	}
	plan := exploitStagePlanForText(text, node.LeadKey, updatedRaw, updated, 3)
	if plan.Stage == "sandbox-escape" {
		t.Fatalf("future next_upgrade inflated current stage: %+v", plan)
	}
	if plan.Stage != "gate0-artifact" {
		t.Fatalf("stage=%q, want gate0-artifact for read-only leak", plan.Stage)
	}
}

func TestStaleExploitStageInputsUseControlEscalationStage(t *testing.T) {
	node := chainNode{
		LeadKey:   "leak|spoofed-injection|airportd-corewlan-unentitled-ops",
		Surface:   "spoofed-injection",
		Stage:     "tcc-data",
		Artifact:  "leak",
		Status:    "open",
		UpdatedAt: "2026-06-06T09:32:35Z",
	}
	progress := time.Now().Add(-24 * time.Hour).Unix()
	esc := learning.Escalation{
		LeadKey:          "spoofed-injection-airportd-corewlan-unentitled-ops",
		Surface:          "spoofed-injection",
		Stage:            learning.StageControl,
		Status:           learning.StatusOpen,
		LastProgressUnix: progress,
	}
	text, updatedRaw, updated := staleExploitStageInputs(node, []learning.Escalation{esc})
	plan := exploitStagePlanForText(text, node.LeadKey, updatedRaw, updated, 3)
	if plan.Stage != "controlled-primitive" {
		t.Fatalf("stage=%q, want controlled-primitive from escalation state", plan.Stage)
	}
	if plan.Stale {
		t.Fatalf("control-stage lead marked stale after recent progress: %+v", plan)
	}
}

func TestBackfillChainGraphIncludesHoldOutcomes(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	defer learning.SetDataRoot("data/learning")
	evidence := filepath.Join(t.TempDir(), "ditto-evidence.txt")
	writeTestFile(t, evidence, "runtime race hit\n")

	learning.RecordOutcome(learning.AttemptResult{
		Surface:             "ditto archive extraction",
		Strategy:            "ditto-extract-parent-dir-symlink-race",
		Outcome:             "hold",
		Evidence:            evidence,
		FAR:                 "0x1056f4008",
		Boundary:            "archive input -> ditto",
		Primitive:           "parent-directory symlink race",
		PreTargetBlocked:    false,
		PreTargetBlockedSet: true,
		Note:                "runtime race hit outside write same-uid only; needs privileged/default Apple consumer or protected denied-baseline target",
		Class:               "race-toctou",
		Method:              "runtime-trace",
		Location:            "ditto:extract",
	})

	graph := chainGraph{Version: 1}
	if got := backfillChainGraph(&graph); got != 1 {
		t.Fatalf("backfilled=%d, want one hold chain node; graph=%+v", got, graph)
	}
	if len(graph.Nodes) != 1 {
		t.Fatalf("nodes=%d, want 1: %+v", len(graph.Nodes), graph.Nodes)
	}
	node := graph.Nodes[0]
	if node.Stage != "race-primitive" || node.Source != "hold-outcome" {
		t.Fatalf("node stage/source=%q/%q, want race-primitive/hold-outcome: %+v", node.Stage, node.Source, node)
	}
	if node.FAR != "0x1056f4008" {
		t.Fatalf("node FAR=%q, want original outcome FAR", node.FAR)
	}
	if !strings.Contains(node.NextUpgrade, "privileged/default Apple consumer") {
		t.Fatalf("next upgrade=%q, want conversion target", node.NextUpgrade)
	}
	rows := composeChainNodes(graph.Nodes, []yieldLane{
		{
			ID:               "privileged-consumer-conversion-lane",
			RewardCeilingUSD: 100000,
			Skill:            "reachability-harness-generator",
			MatchAny:         []string{"race-primitive", "privileged/default Apple consumer", "protected denied-baseline target"},
		},
		{
			ID:               "reachability-harness-generator",
			RewardCeilingUSD: 0,
			Skill:            "reachability-harness-generator",
			MatchAny:         []string{"ditto"},
		},
	}, 0)
	if len(rows) != 1 {
		t.Fatalf("compositions=%d, want one privileged-consumer row: %+v", len(rows), rows)
	}
	if rows[0].RecommendedLane != "privileged-consumer-conversion-lane" {
		t.Fatalf("lane=%q, want privileged-consumer-conversion-lane", rows[0].RecommendedLane)
	}
}

func TestBackfillChainGraphSkipsEmptySuffixHoldOutcomeKeys(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	defer learning.SetDataRoot("data/learning")
	evidence := filepath.Join(t.TempDir(), "runtime-positive.txt")
	writeTestFile(t, evidence, "distinct Apple victim reached anchored primitive\n")

	graph := chainGraph{Version: 1}
	outcomes := []learning.OutcomeEvent{
		{
			Unix:    time.Now().Unix(),
			Surface: "high-reward-lead",
			Outcome: "hold",
			Note:    "task-port controlled read primitive reached; needs real Target Flag conversion",
		},
		{
			Unix:                time.Now().Unix(),
			Surface:             "high-reward-lead",
			Lead:                "research-intel-pac-bypass-controlled-call-escalation",
			Outcome:             "hold",
			Boundary:            "sandboxed producer -> distinct Apple victim",
			Primitive:           "task-port controlled read",
			Evidence:            evidence,
			PreTargetBlocked:    false,
			PreTargetBlockedSet: true,
			Note:                "task-port controlled read primitive reached; needs real Target Flag conversion",
		},
	}
	if got := backfillChainGraphWithOutcomes(&graph, outcomes); got != 1 {
		t.Fatalf("backfilled=%d, want only structured-lead outcome: %+v", got, graph)
	}
	if len(graph.Nodes) != 1 {
		t.Fatalf("nodes=%d, want 1: %+v", len(graph.Nodes), graph.Nodes)
	}
	if graph.Nodes[0].LeadKey != "research-intel-pac-bypass-controlled-call-escalation" {
		t.Fatalf("lead=%q, want structured outcome lead", graph.Nodes[0].LeadKey)
	}
}

func TestBackfillChainGraphSalvagesRuntimePositiveRejectedOutcomes(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	defer learning.SetDataRoot("data/learning")
	evidence := filepath.Join(t.TempDir(), "ditto_parent_symlink.txt")
	writeTestFile(t, evidence, "runtime-positive race hit\n")

	learning.RecordOutcome(learning.AttemptResult{
		Surface:             "ditto archive extraction",
		Strategy:            "focus-rediscovery-current-build",
		Outcome:             "rejected",
		Evidence:            evidence,
		Boundary:            "archive -> ditto consumer",
		Primitive:           "parent-dir symlink race",
		PreTargetBlockedSet: true,
		FAR:                 "0x2000beef",
		Note:                "25F84 verify-gate: --nonAtomicCopies parent-dir symlink race hit at attempt 6 and overwrote outside_dir/victim.bin with archive marker, but outside target was same-uid attacker-writable; no distinct privileged Apple victim/protected side effect; package_block=true until converted",
		Class:               "race-toctou",
		Method:              "runtime-trace",
		Location:            "ditto archive extraction:ditto-extract-parent-dir-symlink-race",
	})
	learning.RecordOutcome(learning.AttemptResult{
		Surface:  "usernoted endpoint matrix",
		Strategy: "xpc-invalid",
		Outcome:  "rejected",
		Note:     "18 launchctl-listed endpoints returned XPC Connection invalid; no notification content dumped and no side effect",
		Class:    "spoofed-injection",
		Method:   "runtime-trace",
		Location: "usernoted:endpoint-matrix",
	})

	graph := chainGraph{Version: 1}
	if got := backfillChainGraph(&graph); got != 1 {
		t.Fatalf("backfilled=%d, want only runtime-positive rejected row salvaged; graph=%+v", got, graph)
	}
	node := graph.Nodes[0]
	if node.Source != "rejected-conversion-backlog" || node.Stage != "race-primitive" {
		t.Fatalf("node source/stage=%q/%q, want rejected-conversion-backlog/race-primitive: %+v", node.Source, node.Stage, node)
	}
	if node.FAR != "0x2000beef" {
		t.Fatalf("node FAR=%q, want rejected outcome FAR", node.FAR)
	}
	if node.Evidence == "" {
		t.Fatalf("salvaged node lost evidence: %+v", node)
	}
	if node.Status != "open" {
		t.Fatalf("salvaged node with real evidence should stay open, got %+v", node)
	}
}

func TestBackfillChainGraphWallsOpenNodeOnTerminalOutcome(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	defer learning.SetDataRoot("data/learning")
	graph := chainGraph{Version: 1, Nodes: []chainNode{{
		LeadKey:     "yield:race-toctou-iokit-kc-extraction-iosurface-doublefetch",
		Surface:     "chain-upgrade",
		Strategy:    "race-toctou-iokit-kc-extraction-iosurface-doublefetch",
		Stage:       "race-primitive",
		Artifact:    "hold",
		CurrentTier: "D",
		TargetTier:  "B",
		Status:      "open",
		Source:      "hold-outcome",
		UpdatedAt:   "2026-07-11T00:00:00Z",
	}}}
	outcomes := []learning.OutcomeEvent{
		{
			Unix:     time.Now().Unix(),
			Outcome:  "walled",
			Lead:     "yield:race-toctou-iokit-kc-extraction-iosurface-doublefetch",
			Surface:  "chain-upgrade",
			Strategy: "race-toctou-iokit-kc-extraction-iosurface-doublefetch",
			Note:     "IOMFB double-fetch-source rotation HARD WALL: copyin-immutable structureInput",
		},
	}
	if got := backfillChainGraphWithOutcomes(&graph, outcomes); got != 1 {
		t.Fatalf("backfill repairs=%d, want 1; graph=%+v", got, graph)
	}
	node := graph.Nodes[0]
	if node.Status != "walled" {
		t.Fatalf("expected node status=walled, got %q: %+v", node.Status, node)
	}
	if !strings.Contains(node.NextUpgrade, "HARD WALL") {
		t.Fatalf("expected NextUpgrade to contain hard wall note, got %q", node.NextUpgrade)
	}
}

func TestBackfillChainGraphMarksOpenMissingEvidenceStale(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	defer learning.SetDataRoot("data/learning")
	missing := filepath.Join(t.TempDir(), "missing-result.txt")
	graph := chainGraph{Version: 1, Nodes: []chainNode{{
		LeadKey:     "leak|audioaccessoryd:com.apple.bluetoothservices|authz-gap",
		Surface:     "audioaccessoryd:com.apple.BluetoothServices",
		Strategy:    "authz-gap",
		Stage:       "sandbox-foothold",
		Artifact:    "leak",
		Evidence:    missing,
		CurrentTier: "C",
		TargetTier:  "A",
		Status:      "open",
		Source:      "finding-ledger",
		UpdatedAt:   "2026-07-11T00:24:24Z",
	}}}
	if got := backfillChainGraphWithOutcomes(&graph, nil); got != 1 {
		t.Fatalf("backfill repairs=%d, want stale-evidence repair; graph=%+v", got, graph)
	}
	node := graph.Nodes[0]
	if node.Status != "stale-evidence" {
		t.Fatalf("missing evidence node status=%q, want stale-evidence: %+v", node.Status, node)
	}
	if !strings.Contains(node.NextUpgrade, missing) {
		t.Fatalf("next upgrade should name missing evidence path, got %q", node.NextUpgrade)
	}
	if open := filterChainNodes(graph.Nodes, "open", 0); len(open) != 0 {
		t.Fatalf("stale missing-evidence node must not remain open: %+v", open)
	}
}

func TestBackfillChainGraphKeepsCCREvidenceOpen(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	defer learning.SetDataRoot("data/learning")
	graph := chainGraph{Version: 1, Nodes: []chainNode{{
		LeadKey:     "ccr-evidence-node",
		Surface:     "QuickLook",
		Strategy:    "thumbnail",
		Stage:       "sandbox-foothold",
		Artifact:    "hold",
		Evidence:    "<<ccr:abc123,string,128B>>",
		CurrentTier: "D",
		TargetTier:  "B",
		Status:      "open",
		Source:      "hold-outcome",
		UpdatedAt:   "2026-07-18T00:00:00Z",
	}}}
	if got := backfillChainGraphWithOutcomes(&graph, nil); got != 0 {
		t.Fatalf("CCR evidence should not need graph repair, got %d changes: %+v", got, graph)
	}
	if graph.Nodes[0].Status != "open" {
		t.Fatalf("CCR evidence node should stay open, got %+v", graph.Nodes[0])
	}
}

func TestValidateChainEvidencePathUsesGraphRelativeResolution(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLEWORM_CHAIN_GRAPH", filepath.Join(dir, "chain.json"))
	writeTestFile(t, filepath.Join(dir, "work", "evidence.txt"), "chain evidence\n")
	if err := validateChainEvidencePath("work/evidence.txt"); err != nil {
		t.Fatalf("graph-relative evidence should validate: %v", err)
	}
	if err := validateChainEvidencePath("<<ccr:abc123,string,128B>>"); err != nil {
		t.Fatalf("CCR evidence should validate: %v", err)
	}
	if err := validateChainEvidencePath(dir); err == nil {
		t.Fatalf("directory evidence should be rejected")
	}
	if err := validateChainEvidencePath("work/missing.txt"); err == nil {
		t.Fatalf("missing evidence should be rejected")
	}
}

// TestUpsertChainBridgeUpdateIsPersisted pins the defect reported by hunt cycle
// cycle-26-1788342597511: the update path mutated the in-memory graph and returned false,
// so `mutateChainGraphCount` never saved. A pass that only REFINES existing bridge rows
// exited 0 with the refined JSON on stdout and nothing on disk.
func TestUpsertChainBridgeUpdateIsPersisted(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "chain_graph.json")
	t.Setenv("APPLEWORM_CHAIN_GRAPH", path)

	seed := chainBridge{
		BridgeKey:     "src->sink",
		SourceLeadKey: "src",
		SinkLeadKey:   "sink",
		Hypothesis:    "seed hypothesis",
		Confidence:    35,
		Status:        "open",
		Source:        "llm",
		CreatedAt:     "2026-09-01T00:00:00Z",
		UpdatedAt:     "2026-09-01T00:00:00Z",
	}
	if _, n := mutateChainGraphCount(func(graph *chainGraph) int {
		if upsertChainBridge(graph, seed) {
			return 1
		}
		return 0
	}); n != 1 {
		t.Fatalf("seed insert count=%d, want 1", n)
	}

	// Refinement-only pass: same bridge_key, lowered confidence (the measured 35 -> 12).
	refined := seed
	refined.Confidence = 12
	refined.CreatedAt = ""
	refined.UpdatedAt = "2026-09-02T00:00:00Z"
	if !upsertChainBridge(&chainGraph{Bridges: []chainBridge{seed}}, refined) {
		t.Fatalf("update path returned false; a refinement must report a change so the ledger is saved")
	}
	mutateChainGraph(func(graph *chainGraph) bool {
		return upsertChainBridge(graph, refined)
	})

	// Read back from disk, not from the return value: the defect was a lost WRITE.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk chainGraph
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	if len(onDisk.Bridges) != 1 {
		t.Fatalf("bridges on disk=%d, want 1", len(onDisk.Bridges))
	}
	if onDisk.Bridges[0].Confidence != 12 {
		t.Fatalf("on-disk confidence=%d, want the refined 12 (refinement was discarded)", onDisk.Bridges[0].Confidence)
	}
	if onDisk.Bridges[0].CreatedAt != "2026-09-01T00:00:00Z" {
		t.Fatalf("on-disk created_at=%q, want the original creation stamp preserved", onDisk.Bridges[0].CreatedAt)
	}
}

// TestUpsertChainBridgeIdenticalRerunDoesNotRewrite is the must-still-fail opposite edge:
// making the update path report a change must NOT turn every idempotent re-run into a
// rewrite of the 1.4 MB ledger. Only a genuine content delta may persist.
func TestUpsertChainBridgeIdenticalRerunDoesNotRewrite(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "chain_graph.json")
	t.Setenv("APPLEWORM_CHAIN_GRAPH", path)

	seed := chainBridge{
		BridgeKey:       "src->sink",
		SourceLeadKey:   "src",
		SinkLeadKey:     "sink",
		RelatedLeadKeys: []string{"a", "b"},
		Hypothesis:      "seed hypothesis",
		Confidence:      35,
		Status:          "open",
		Source:          "llm",
		CreatedAt:       "2026-09-01T00:00:00Z",
		UpdatedAt:       "2026-09-01T00:00:00Z",
	}
	mutateChainGraph(func(graph *chainGraph) bool { return upsertChainBridge(graph, seed) })
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Same content, only the caller-stamped UpdatedAt differs. Must be a no-op.
	rerun := seed
	rerun.CreatedAt = ""
	rerun.UpdatedAt = "2026-09-02T00:00:00Z"
	if upsertChainBridge(&chainGraph{Bridges: []chainBridge{seed}}, rerun) {
		t.Fatalf("identical re-run reported a change; timestamp-only deltas must not rewrite the ledger")
	}
	mutateChainGraph(func(graph *chainGraph) bool { return upsertChainBridge(graph, rerun) })

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("ledger was rewritten by an idempotent re-run:\nbefore=%s\nafter=%s", before, after)
	}
}

// Live 2026-12-14: chain synthesis paired "leak|lead:yield:<lead>" with "<lead>" (the same lead under
// its finding-signature spelling) and served a self-chain row. Endpoint identity must be the canonical
// lead routing identity.
func TestChainBridgeEndpointIdentityStripsFindingSigLeadWrapper(t *testing.T) {
	lead := "reachable-parser:quarantine_kext_xattr_parser__local_app_-__kernel_-com_apple_security_quarantine__info_parse"
	wrapped := "leak|lead:yield:" + lead
	a := chainNode{LeadKey: wrapped, Surface: "Quarantine.kext setinfo"}
	b := chainNode{LeadKey: lead, Surface: "com.apple.quarantine xattr parser"}
	if !chainBridgeNodesSameEndpoint(a, b) {
		t.Fatalf("%q and its bare lead are one endpoint; pairing them synthesizes a self-chain", wrapped)
	}
	if !chainBridgeSameEndpoint(chainBridge{SourceLeadKey: wrapped, SinkLeadKey: lead}) {
		t.Fatalf("a bridge between a lead and its own finding-signature alias must be same-endpoint")
	}
	if chainBridgeNodesSameEndpoint(a, chainNode{LeadKey: "reachable-parser:other_parser_distinct_lead", Surface: "other surface"}) {
		t.Fatalf("distinct leads must stay distinct endpoints")
	}
}
