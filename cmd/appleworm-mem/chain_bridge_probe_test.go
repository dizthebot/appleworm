package main

import (
	"strings"
	"testing"
)

func TestChainBridgeProbeDerivesFromTypedStagesNotSurfaceKeywords(t *testing.T) {
	c := chainBridgeCandidate{
		Source: chainNode{LeadKey: "tcc-ssfilecopysender", Surface: "tcc:SSFileCopySender", Stage: "sandbox-data-primitive"},
		Sink:   chainNode{LeadKey: "smbfs-xsym-symlink-cache-race", Surface: "com.apple.filesystems.smbfs", Stage: "race-primitive", NextUpgrade: "find privileged/default Apple consumer"},
	}
	probe := chainBridgeProbe(c)
	for _, banned := range []string{"backupd", "sparsebundle", "diskimagesiod"} {
		if strings.Contains(probe, banned) {
			t.Fatalf("probe for smbfs race bridge must not reuse unrelated %q recipe: %s", banned, probe)
		}
	}
	for _, want := range []string{"tcc:SSFileCopySender", "com.apple.filesystems.smbfs", "race window", "find privileged/default Apple consumer"} {
		if !strings.Contains(probe, want) {
			t.Fatalf("probe missing %q: %s", want, probe)
		}
	}
}

func TestChainBridgeProbeControlledSinkStillRoutesToTargetFlag(t *testing.T) {
	c := chainBridgeCandidate{
		Source: chainNode{LeadKey: "a", Surface: "WebContent", Stage: "validated-primitive"},
		Sink:   chainNode{LeadKey: "b", Surface: "AGXAccelerator", Stage: "controlled-primitive"},
	}
	if probe := chainBridgeProbe(c); !strings.Contains(probe, "Target Flag capture") || !strings.Contains(probe, "AGXAccelerator") {
		t.Fatalf("controlled sink must route to Target Flag capture naming the sink: %s", probe)
	}
	c.Sink.Stage = "crash"
	if probe := chainBridgeProbe(c); !strings.Contains(probe, "crash IPS") || strings.Contains(probe, "Target Flag") {
		t.Fatalf("crash sink must ask for victim crash artifact, not Target Flag: %s", probe)
	}
}

func TestRefreshDeterministicChainBridgeProbesOnlyRewritesOpenFallbackRows(t *testing.T) {
	stale := "build a one-command App-Sandbox PoC that creates a valid sparsebundle fixture, sends it through backupd"
	graph := chainGraph{
		Nodes: []chainNode{
			{LeadKey: "src", Surface: "tcc:SSFileCopySender", Stage: "sandbox-data-primitive"},
			{LeadKey: "sink", Surface: "com.apple.filesystems.smbfs", Stage: "race-primitive"},
		},
		Bridges: []chainBridge{
			{BridgeKey: "fallback-open", SourceLeadKey: "src", SinkLeadKey: "sink", Probe: stale, Source: "deterministic-fallback", Status: "open"},
			{BridgeKey: "llm-open", SourceLeadKey: "src", SinkLeadKey: "sink", Probe: "operator authored probe", Source: "llm-fixture", Status: "open"},
			{BridgeKey: "fallback-walled", SourceLeadKey: "src", SinkLeadKey: "sink", Probe: stale, Source: "deterministic-fallback", Status: "walled"},
			{BridgeKey: "fallback-missing-node", SourceLeadKey: "src", SinkLeadKey: "gone", Probe: stale, Source: "deterministic-fallback", Status: "open"},
		},
	}
	if n := refreshDeterministicChainBridgeProbes(&graph); n != 1 {
		t.Fatalf("refreshed %d bridges, want exactly 1", n)
	}
	if strings.Contains(graph.Bridges[0].Probe, "backupd") || !strings.Contains(graph.Bridges[0].Probe, "com.apple.filesystems.smbfs") {
		t.Fatalf("open fallback bridge not re-derived: %s", graph.Bridges[0].Probe)
	}
	if graph.Bridges[1].Probe != "operator authored probe" {
		t.Fatalf("LLM-authored probe was overwritten: %s", graph.Bridges[1].Probe)
	}
	if graph.Bridges[2].Probe != stale || graph.Bridges[3].Probe != stale {
		t.Fatal("walled or endpoint-missing fallback bridges must be left untouched")
	}
	if n := refreshDeterministicChainBridgeProbes(&graph); n != 0 {
		t.Fatalf("second refresh must be idempotent, changed %d", n)
	}
}
