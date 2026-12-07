package main

import "testing"

// Real lead keys observed in data/learning/feedback.jsonl on 2026-07-30, where
// recursive composition had grown keys past 400 characters and split one lead's
// history across many escalation rows.
func TestChainBridgePseudoLeadKeyCatchesSlugifiedVariants(t *testing.T) {
	pseudo := []string{
		"chain-synthesis:research-intel-webkit-gpu-process-ipc-sandbox-hop:quicktime_thumbnails-videotoolbox_h264-mov_mp4_h264",
		// The variant that escaped the old prefix list: ":" slugified to "_".
		"chain-synthesis_research-intel-imessage-nskeyedunarchiver-object-graph_chain-synthesis_research-intel-webkit-gpu-process-ipc-sandbox-hop",
		"bridge-chain-synthesis-chain-synthesis-research-intel-webkit-gpu-process-ipc-sandbox-hop",
		"yield:chain-synthesis:a:b",
		"chain_synthesis_a_b",
		"chain-bridge:a:b",
	}
	for _, key := range pseudo {
		if !chainBridgePseudoLeadKey(key) {
			t.Errorf("chainBridgePseudoLeadKey(%q) = false, want true", key)
		}
	}

	real := []string{
		"research-intel-webkit-gpu-process-ipc-sandbox-hop",
		"quicklook_web_archive-webkit_webarchive-webarchive",
		"apple-cve-cve-2026-64728-macos-26-6-webkit",
		"spotlight-archives-libarchive-zip64",
	}
	for _, key := range real {
		if chainBridgePseudoLeadKey(key) {
			t.Errorf("chainBridgePseudoLeadKey(%q) = true, want false", key)
		}
	}
}

func TestChainSynthesisDepthFromKeyIsSeparatorAgnostic(t *testing.T) {
	cases := map[string]int{
		"research-intel-webkit-gpu-process-ipc-sandbox-hop": 0,
		"chain-synthesis:a:b":                               1,
		"chain-synthesis_a_b":                               1,
		"chain_synthesis_a_b":                               1,
		"chain-synthesis:a:chain-synthesis:b":               2,
		"chain-synthesis_a_chain-synthesis_b":               2,
		"chain-synthesis:chain-synthesis:chain-synthesis:x": 3,
	}
	for key, want := range cases {
		if got := chainSynthesisDepthFromKey(key); got != want {
			t.Errorf("chainSynthesisDepthFromKey(%q) = %d, want %d", key, got, want)
		}
	}
}

func TestChainNodeSynthesisDepthPrefersTypedField(t *testing.T) {
	// Typed field wins over the key shape.
	node := chainNode{LeadKey: "chain-synthesis:a:chain-synthesis:b", SynthesisDepth: 1}
	if got := chainNodeSynthesisDepth(node); got != 1 {
		t.Errorf("typed depth = %d, want 1", got)
	}
	// Legacy row with no typed field falls back to the key.
	legacy := chainNode{LeadKey: "chain-synthesis:a:chain-synthesis:b"}
	if got := chainNodeSynthesisDepth(legacy); got != 2 {
		t.Errorf("legacy depth = %d, want 2", got)
	}
}

func TestChainSynthesisLeadKeyIsBoundedAndStable(t *testing.T) {
	source := chainNode{LeadKey: "sink-component"}
	sink := chainNode{LeadKey: "source-component"}
	roots := append(chainNodeSynthesisRoots(source), chainNodeSynthesisRoots(sink)...)

	got := chainSynthesisLeadKey(roots, source, sink)
	want := "chain-synthesis:sink-component:source-component"
	if got != want {
		t.Fatalf("lead key = %q, want %q", got, want)
	}
	// Order-stable: swapping endpoints yields the same key, so one logical lead
	// does not fan out into several escalation rows.
	swapped := chainSynthesisLeadKey(
		append(chainNodeSynthesisRoots(sink), chainNodeSynthesisRoots(source)...), sink, source)
	if swapped != got {
		t.Errorf("swapped key = %q, want %q", swapped, got)
	}
	// Composing the result again cannot nest: it is now a pseudo key, so it is
	// excluded from candidacy, and its depth is detectable.
	if !chainBridgePseudoLeadKey(got) {
		t.Errorf("composed key %q not recognized as pseudo", got)
	}
	if d := chainSynthesisDepthFromKey(got); d != 1 {
		t.Errorf("composed key depth = %d, want 1", d)
	}
}

func TestRecursiveSynthesisGateUsesTypedDepth(t *testing.T) {
	// Typed depth trips the gate even though the key itself is short.
	item := &yieldNextItem{Kind: "chain-synthesis", LeadKey: "chain-synthesis:a:b", SynthesisDepth: 4, Priority: 160}
	annotateYieldNextRecursiveSynthesisGate(item)
	if item.Status != "producer-materialization-required" {
		t.Errorf("status = %q, want producer-materialization-required", item.Status)
	}
	if item.Priority > 92 {
		t.Errorf("priority = %d, want <= 92", item.Priority)
	}

	// Shallow synthesis is left alone.
	shallow := &yieldNextItem{Kind: "chain-synthesis", LeadKey: "chain-synthesis:a:b", SynthesisDepth: 1, Priority: 160}
	annotateYieldNextRecursiveSynthesisGate(shallow)
	if shallow.Status != "" {
		t.Errorf("shallow status = %q, want empty", shallow.Status)
	}
	if shallow.Priority != 160 {
		t.Errorf("shallow priority = %d, want 160", shallow.Priority)
	}
}
