package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestRankBountyLeadsSkipsClosedLeadWorkspace(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{{
		ID: "services-rce", MaxRewardUSD: 100000, MatchAny: []string{"service"},
	}}}
	cues := []intelligence.ResearchIntelCue{
		{ID: "closed-service", Title: "Closed service", Component: "Apple service", BugClass: "sandbox-escape"},
		{ID: "open-service", Title: "Open service", Component: "Apple service", BugClass: "sandbox-escape"},
	}
	info, err := learning.LeadWorkspaceForKey("research-intel-closed-service")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(info.ManifestPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(learning.LeadWorkspaceManifest{
		Version: 1, LeadKey: info.LeadKey, Status: "closed", CloseReason: "hard_wall:test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(info.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rows := rankBountyLeads(cues, rewards, nil, 0, 0)
	if len(rows) != 1 || rows[0].CueID != "open-service" {
		t.Fatalf("rows=%+v, want only open-service", rows)
	}
}

func TestRankBountyLeadsSkipsResourceDeltaParkedLead(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(root)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	// parked-lead: latest blocker is a typed runtime-lab resource absence
	// (host-policy, the exact recurring agx-saved-state case) with retry-later and
	// no newer resource_delta anywhere for that subtype -> must be suppressed.
	// cleared-lead: a static-input (producer-absent) blocker plus a newer
	// lead-scoped resource_delta -> must re-admit. A producer-absent subtype is
	// deliberately NOT fleet-scoped, so clearing it cannot leak across and unpark
	// the host-policy parked-lead. open-lead: no feedback -> must admit.
	rows := []map[string]any{
		{"unix": 1000, "kind": "observation", "lead": "research-intel-parked-lead",
			"failure_class": "transient-infra", "failure_subtype": "host-policy",
			"next_action": "retry-later", "outcome": "hold"},
		{"unix": 1000, "kind": "observation", "lead": "research-intel-cleared-lead",
			"failure_class": "transient-infra", "failure_subtype": "producer-absent",
			"next_action": "retry-later", "outcome": "hold"},
		{"unix": 2000, "kind": "observation", "lead": "research-intel-cleared-lead",
			"failure_subtype": "producer-absent", "resource_delta": true, "outcome": "leaked"},
	}
	var buf strings.Builder
	for _, r := range rows {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(root, "feedback.jsonl"), []byte(buf.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	rewards := &appleBountyRewards{Rewards: []appleBountyReward{{
		ID: "services-rce", MaxRewardUSD: 100000, MatchAny: []string{"service"},
	}}}
	cues := []intelligence.ResearchIntelCue{
		{ID: "parked-lead", Title: "Parked", Component: "Apple service", BugClass: "sandbox-escape"},
		{ID: "cleared-lead", Title: "Cleared", Component: "Apple service", BugClass: "sandbox-escape"},
		{ID: "open-lead", Title: "Open", Component: "Apple service", BugClass: "sandbox-escape"},
	}
	got := map[string]bool{}
	for _, row := range rankBountyLeads(cues, rewards, nil, 0, 0) {
		got[row.CueID] = true
	}
	if got["parked-lead"] {
		t.Fatalf("parked-lead on an uncleared host-policy blocker must be suppressed; got=%v", got)
	}
	if !got["cleared-lead"] {
		t.Fatalf("cleared-lead has a newer resource_delta and must re-admit; got=%v", got)
	}
	if !got["open-lead"] {
		t.Fatalf("open-lead has no blocker and must admit; got=%v", got)
	}
}

func TestRankBountyLeadsSkipsDeferredResearchIntel(t *testing.T) {
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{{
		ID: "browser-sandbox-escape", MaxRewardUSD: 1000000, MatchAny: []string{"webkit"},
	}}}
	cues := []intelligence.ResearchIntelCue{
		{ID: "deferred-webkit", Status: "deferred", Component: "WebKit", BugClass: "sandbox escape", ArtifactRequirement: "Gate-0 artifact"},
		{ID: "open-webkit", Status: "new", Component: "WebKit", BugClass: "sandbox escape", ArtifactRequirement: "Gate-0 artifact"},
	}

	rows := rankBountyLeads(cues, rewards, nil, 0, 0)
	if len(rows) != 1 || rows[0].CueID != "open-webkit" {
		t.Fatalf("rows=%+v, want only open-webkit", rows)
	}
}

func TestBestBountyRewardForCuePrefersHighValueSpecificClass(t *testing.T) {
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{
		{
			ID:           "macos-tcc-sensitive-data-no-flag",
			MaxRewardUSD: 1000,
			MatchAny:     []string{"tcc", "photos"},
		},
		{
			ID:           "macos-tcc-target-flag-sandboxed",
			MaxRewardUSD: 10000,
			MatchAny:     []string{"tcc", "target-flag"},
			MatchAll:     []string{"sandbox"},
		},
	}}
	cue := intelligence.ResearchIntelCue{
		ID:                  "tccdb",
		Title:               "TCC.db mutation from sandboxed app",
		Component:           "TCC / tccd",
		BugClass:            "tcc-bypass",
		Primitive:           "TCC Target Flag row mutation",
		ArtifactRequirement: "App Sandbox proof plus TCC.db row change",
		Tags:                []string{"tcc", "target-flag", "sandbox"},
	}
	reward, ok := bestBountyRewardForCue(cue, rewards)
	if !ok {
		t.Fatal("expected reward match")
	}
	if reward.ID != "macos-tcc-target-flag-sandboxed" {
		t.Fatalf("reward=%q, want sandboxed TCC Target Flag", reward.ID)
	}
}

func TestRankBountyLeadsSortsByExpectedValue(t *testing.T) {
	learning.SetDataRoot(t.TempDir()) // hermetic: no learned/verdict history → EV factors are neutral 1.0
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{
		{
			ID:           "macos-gatekeeper-complete",
			MaxRewardUSD: 100000,
			MatchAny:     []string{"gatekeeper", "quarantine"},
			Artifact:     "Safari-downloaded quarantined app bypasses Gatekeeper",
		},
		{
			ID:           "macos-tcc-sensitive-data-no-flag",
			MaxRewardUSD: 1000,
			MatchAny:     []string{"tcc", "photos"},
			Artifact:     "TCC data read without Target Flag",
		},
	}}
	cues := []intelligence.ResearchIntelCue{
		{
			ID:                  "tcc",
			Title:               "Photos data leak",
			Component:           "TCC",
			BugClass:            "tcc-bypass",
			ArtifactRequirement: "protected photos bytes",
			Tags:                []string{"tcc", "photos"},
			Priority:            99,
		},
		{
			ID:                  "gatekeeper",
			Title:               "Gatekeeper quarantine bypass",
			Component:           "Gatekeeper",
			BugClass:            "gatekeeper-bypass",
			ArtifactRequirement: "Safari download quarantine present",
			Tags:                []string{"gatekeeper", "quarantine"},
			Priority:            60,
		},
	}
	rows := rankBountyLeads(cues, rewards, nil, 0, 0)
	if len(rows) != 2 {
		t.Fatalf("rows=%d, want 2", len(rows))
	}
	if rows[0].CueID != "gatekeeper" {
		t.Fatalf("top cue=%q, want gatekeeper: %+v", rows[0].CueID, rows)
	}
	if rows[0].MaxRewardUSD != 100000 {
		t.Fatalf("max reward=%d, want 100000", rows[0].MaxRewardUSD)
	}
}

func TestRankBountyLeadsLoadsHistoryOncePerClass(t *testing.T) {
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{{
		ID: "kernel", MaxRewardUSD: 1000000, MatchAny: []string{"kernel"},
	}}}
	cues := []intelligence.ResearchIntelCue{
		{ID: "kernel-a", Title: "Kernel A", Component: "Kernel", BugClass: "kernel-memory-corruption"},
		{ID: "kernel-b", Title: "Kernel B", Component: "Kernel", BugClass: "kernel-memory-corruption"},
	}
	originalLearned, originalVerdict := learnedClassFactorForBounty, verdictRealizedFactorForBounty
	learnedLoads, verdictLoads := 0, 0
	learnedClassFactorForBounty = func(string, int64) float64 { learnedLoads++; return 1 }
	verdictRealizedFactorForBounty = func(string) float64 { verdictLoads++; return 1 }
	t.Cleanup(func() {
		learnedClassFactorForBounty, verdictRealizedFactorForBounty = originalLearned, originalVerdict
	})

	rows := rankBountyLeads(cues, rewards, nil, 0, 0)
	if len(rows) != 2 {
		t.Fatalf("rows=%d, want 2", len(rows))
	}
	if learnedLoads != 1 || verdictLoads != 1 {
		t.Fatalf("history loads learned=%d verdict=%d, want one per class", learnedLoads, verdictLoads)
	}
}

func TestRankBountyLeadsSkipsInternalWorkflowCues(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{
		{
			ID:           "browser-sandbox-escape",
			MaxRewardUSD: 1000000,
			MatchAny:     []string{"browser", "webkit", "kernel", "sandbox"},
			Artifact:     "stock Gate-0 victim artifact",
		},
	}}
	cues := []intelligence.ResearchIntelCue{
		{
			ID:                  "hidden-zero-lead-scoring-rinp",
			Title:               "Score leads for hidden zeroes before deep reversing or fuzzing",
			Component:           "APPLEWORM lead ranking / kernel, parser, daemon, and sandbox candidates",
			BugClass:            "lead-triage-scoring",
			Primitive:           "Expose weakest term so one exciting dimension cannot hide a zero-value lead",
			ArtifactRequirement: "Lead note listing reachability, impact, novelty, proof, weakest term, and cheap oracle",
			Tags:                []string{"lead-selection", "triage", "reachability", "impact", "novelty", "proof", "known-walls"},
			Priority:            85,
		},
		{
			ID:                  "browser-webcontent-sandbox-escape-reward-lane",
			Title:               "Browser WebContent sandbox escape reward lane",
			Component:           "Safari / WebKit / JavaScriptCore / WebContent / GPU and broker services",
			BugClass:            "browser-sandbox-escape",
			Primitive:           "broker pivot",
			ArtifactRequirement: "Safari/WebContent victim artifact",
			Tags:                []string{"browser", "sandbox"},
			Priority:            90,
		},
	}

	rows := rankBountyLeads(cues, rewards, nil, 0, 0)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want only real Apple target cue: %+v", len(rows), rows)
	}
	if rows[0].CueID != "browser-webcontent-sandbox-escape-reward-lane" {
		t.Fatalf("ranked cue=%q, want browser target only: %+v", rows[0].CueID, rows)
	}
}

func TestRankBountyLeadsSkipsAppleCVEMatrixLifecycleCues(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{
		{
			ID:           "webkit-memory-safety",
			MaxRewardUSD: 100000,
			MatchAny:     []string{"webkit", "memory safety"},
			Artifact:     "stock Gate-0 WebKit victim artifact",
		},
	}}
	cues := []intelligence.ResearchIntelCue{
		{
			ID:                  "apple-cve-variant-cve-2026-43742-macos-26-5-2-webkit",
			Title:               "CVE-2026-43742 macOS 26.5.2 WebKit variant hunt",
			Component:           "WebKit",
			BugClass:            "memory_corruption/memory safety",
			ArtifactRequirement: "CVE-specific changed leaf, N-1/N patch diff, concrete target image, and Gate-0 runtime artifact",
			SourceIDs:           []string{"apple-cve-matrix"},
			Tags:                []string{"apple-cve", "variant-hunt", "patch-diff", "status-needs-diff", "substatus-queued-diff"},
			Priority:            80,
		},
		{
			ID:                  "apple-cve-target-map-cve-2026-43742-macos-26-5-2-webkit",
			Title:               "CVE-2026-43742 WebKit target-map repair",
			Component:           "WebKit",
			BugClass:            "memory_corruption/memory safety",
			ArtifactRequirement: "structured target-map repair",
			SourceIDs:           []string{"fixture"},
			Tags:                []string{"apple-cve", "target-map"},
			Priority:            80,
		},
		{
			ID:                  "manual-webkit-memory-safety-lane",
			Title:               "Manual WebKit memory safety public-intel cue",
			Component:           "WebKit",
			BugClass:            "memory safety",
			ArtifactRequirement: "stock Safari/WebContent victim artifact",
			SourceIDs:           []string{"fixture"},
			Tags:                []string{"webkit"},
			Priority:            80,
		},
	}

	rows := rankBountyLeads(cues, rewards, nil, 100000, 0)
	if len(rows) != 1 || rows[0].CueID != "manual-webkit-memory-safety-lane" {
		t.Fatalf("rows=%+v, want only manual WebKit cue", rows)
	}
}

// DECISION 2026-10-22 (structured-signals HARD RULE, not an invariant worth keeping): bountyArtifactConfidence
// used to scan cue.ArtifactRequirement/HarnessIdea/RejectionRisk prose and rank a bare "target flag" mention as
// the single highest-confidence artifact type (0.85) -- the same inversion fixed in outcome.go/verdict.go: the
// realized Apple ledger holds 0 accepted / 2 rejected Target Flag submissions. Confidence must now come from the
// cue's own TYPED assessed bounty tier (researchIntelBountyYield, which prefers the structured YieldTier field),
// never from a keyword search over free-text evidence prose.
func TestBountyArtifactConfidenceIgnoresTargetFlagProseKeyword(t *testing.T) {
	flagWorded := intelligence.ResearchIntelCue{
		ID: "flag-worded", BugClass: "tcc-bypass", YieldTier: "C",
		ArtifactRequirement: "distinct Apple victim Target Flag capture, commpage-user register value",
	}
	crashWorded := intelligence.ResearchIntelCue{
		ID: "crash-worded", BugClass: "tcc-bypass", YieldTier: "C",
		ArtifactRequirement: "panic IPS log with the vulnerable function on the faulting thread",
	}
	if got, want := bountyArtifactConfidence(flagWorded), bountyArtifactConfidence(crashWorded); got != want {
		t.Fatalf("two cues with the same assessed tier must have equal confidence regardless of ArtifactRequirement wording: flag-worded=%v crash-worded=%v", got, want)
	}
}

// A cue whose assessed tier is realistically higher (S > D) must carry higher artifact confidence; the prior
// is monotonic in the typed tier, not a flat default.
func TestBountyArtifactConfidenceMonotonicInAssessedTier(t *testing.T) {
	low := intelligence.ResearchIntelCue{ID: "low", BugClass: "sideeffect", YieldTier: "D"}
	high := intelligence.ResearchIntelCue{ID: "high", BugClass: "kernel-rce", YieldTier: "S"}
	if lo, hi := bountyArtifactConfidence(low), bountyArtifactConfidence(high); !(hi > lo) {
		t.Fatalf("an S-tier cue must have higher artifact confidence than a D-tier cue: low=%v high=%v", lo, hi)
	}
}

// bountyArtifactConfidence must be a PURE function of the cue: TestRankBountyLeadsPaidVerdictRaisesClassEV
// asserts a paid verdict scales a class's lead EV by EXACTLY VerdictRealizedFactor, which only holds if
// confidence never reads the live verdict ledger (it would otherwise double-count the same realized signal).
func TestBountyArtifactConfidenceIsPureOfLedgerState(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	cue := intelligence.ResearchIntelCue{ID: "pure", BugClass: "kernel-memory-corruption", YieldTier: "A"}
	before := bountyArtifactConfidence(cue)
	learning.RecordVerdict(learning.AppleVerdict{Ticket: "OE-PURE", Surface: "x", Class: bountyClassForCue(cue), Status: "paid", Tier: "S", USD: 1000000})
	if after := bountyArtifactConfidence(cue); after != before {
		t.Fatalf("bountyArtifactConfidence must not change when the ledger changes: before=%v after=%v", before, after)
	}
}

// bountyReachability used to substring-scan the full joined cue text (ID/Title/Component/Boundary/BugClass/
// Primitive/AttackerModel/Preconditions/HarnessIdea/ArtifactRequirement/RejectionRisk/Tags). Two cues in the
// SAME typed win-class must reach the same reachability even when their free-text fields differ completely.
func TestBountyReachabilityKeyedByTypedClassNotProseText(t *testing.T) {
	a := intelligence.ResearchIntelCue{ID: "a", Component: "TCC", BugClass: "tcc-bypass", Title: "Photos leak via sandboxed app", Tags: []string{"tcc", "photos"}}
	b := intelligence.ResearchIntelCue{ID: "b", Component: "tccd", BugClass: "tcc-bypass", Title: "Totally different wording, same class", AttackerModel: "unrelated prose that never appeared in a", Tags: []string{"tcc"}}
	if bountyClassForCue(a) != bountyClassForCue(b) {
		t.Fatalf("fixture must share one class: a=%q b=%q", bountyClassForCue(a), bountyClassForCue(b))
	}
	if ra, rb := bountyReachability(a), bountyReachability(b); ra != rb {
		t.Fatalf("same typed class must yield the same reachability regardless of prose: a=%v b=%v", ra, rb)
	}
}

func TestBountyTermAliases(t *testing.T) {
	text := "sandboxed app obtains protected Photos and Location data"
	if !bountyTermMatch(text, "sensitive") {
		t.Fatal("protected Photos/Location should match sensitive")
	}
	if bountyTermMatch("kernel task-port primitive", "userspace") {
		t.Fatal("kernel primitive must not match userspace")
	}
	if bountyTermMatch("possible vulnerable Apple service", "ble") {
		t.Fatal("ble must match a BLE token, not substrings inside unrelated words")
	}
	if !bountyTermMatch("AWDL BLE proximity frame", "ble") {
		t.Fatal("BLE token should match ble")
	}
}

// 2026-11-26: rankBountyLeads evaluated EffectiveStatus(nil), so the typed
// research-intel mark overlay (apple_research_state.json) was ignored and a cue
// marked dead kept ranking off its stale manifest status (cue
// feed-github-search-sptm-kernelcache-d3186b85c957 was marked dead 09:13Z and
// re-leased minutes later). state-closed is marked dead in the state; the live
// cue with the same text must still rank.
func TestRankBountyLeadsHonorsResearchIntelStateOverlay(t *testing.T) {
	learning.SetDataRoot(t.TempDir()) // hermetic: no feedback/workspace ledgers
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{{
		ID: "rce", MaxRewardUSD: 100000, MatchAny: []string{"service"},
	}}}
	state := &intelligence.ResearchIntelState{
		Cues: map[string]intelligence.ResearchIntelCueMark{
			"state-closed": {Status: "dead"},
		},
	}
	cues := []intelligence.ResearchIntelCue{
		{ID: "state-closed", Status: "new", Title: "dead-marked service", Component: "service", BugClass: "rce"},
		{ID: "live-service", Status: "new", Title: "live service", Component: "service", BugClass: "rce"},
	}
	rows := rankBountyLeads(cues, rewards, state, 0, 0)
	if len(rows) != 1 || rows[0].CueID != "live-service" {
		t.Fatalf("rows=%+v, want only live-service", rows)
	}
	// nil state (CLI -status query path already filtered) still ranks both.
	rows = rankBountyLeads(cues, rewards, nil, 0, 0)
	if len(rows) != 2 {
		t.Fatalf("nil-state rows=%+v, want both cues", rows)
	}
}

// 2026-11-26: researchIntelCueIsBountyTarget only excluded workflow classes, so
// an unvetted external feed cue with bug_class=unknown and no Apple component
// evidence was admitted to the $-ranked queue (secretsifter-desktop cue ranked
// p96 EV 19686, top of queue, whole lease wasted).
func TestRankBountyLeadsSkipsUnvettedExternalUnknownClass(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{{
		ID:           "rce",
		MaxRewardUSD: 100000,
		MatchAny:     []string{"scanner", "apple", "service"},
	}}}
	cues := []intelligence.ResearchIntelCue{
		// The exact defect shape: unknown class + typed unvetted-external tag.
		{
			ID:        "github-search-unvetted",
			Title:     "third-party secret scanner",
			Component: "Security", BugClass: "unknown",
			ArtifactRequirement: "scan output",
			Tags:                []string{"feed", "github-search", "unvetted-external"},
			Priority:            30,
		},
		// A typed bug class on the same tag must stay admitted (vetting-lane
		// re-admission path): the gate keys on both typed fields, not just the tag.
		{
			ID:        "github-search-known-class",
			Title:     "kernel memory disclosure in a service",
			Component: "kernel", BugClass: "kernel",
			ArtifactRequirement: "panic artifact",
			Tags:                []string{"feed", "github-search", "unvetted-external"},
			Priority:            30,
		},
		// Class derived from title keywords is unvetted even though non-empty.
		{
			ID:        "github-search-title-inferred",
			Title:     "Mobile-Zero-Click-Security scanner service",
			Component: "service", BugClass: "remote code execution", BugClassSource: "title-inferred",
			ArtifactRequirement: "scan output",
			Tags:                []string{"feed", "github-search", "unvetted-external"},
			Priority:            30,
		},
		{
			ID:        "github-search-typed-mark",
			Title:     "Mobile-Zero-Click-Security scanner service",
			Component: "service", BugClass: "remote code execution", BugClassSource: "typed-mark",
			ArtifactRequirement: "scan output",
			Tags:                []string{"feed", "github-search", "unvetted-external"},
			Priority:            30,
		},
		// No tag at all: unchanged behaviour.
		{
			ID:        "plain-cue",
			Title:     "manual apple cue",
			Component: "service", BugClass: "rce",
			Tags: []string{"manual"},
		},
	}
	rows := rankBountyLeads(cues, rewards, nil, 0, 0)
	ids := map[string]bool{}
	for _, row := range rows {
		ids[row.CueID] = true
	}
	if ids["github-search-unvetted"] {
		t.Fatalf("rows=%+v, want the unknown-class unvetted cue suppressed", rows)
	}
	if ids["github-search-title-inferred"] || !ids["github-search-typed-mark"] {
		t.Fatalf("rows=%+v, want title-inferred suppressed and typed-mark admitted", rows)
	}
	if !ids["github-search-known-class"] || !ids["plain-cue"] {
		t.Fatalf("rows=%+v, want typed-class unvetted cue and plain cue still ranked", rows)
	}
}
