package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

func TestResearchIntelTrajectoryRequiresOrderedIndependentValidation(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	appendTrajectoryEvent := func(eventType huntlog.EventType, payload any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := hl.Append(t.Context(), huntlog.HuntEvent{Type: string(eventType), Payload: raw}); err != nil {
			t.Fatal(err)
		}
	}
	leadID := "research-intel-agx-current"
	provenance := huntlog.ReviewProvenance{SourceRoot: "agx-firmware", SourceRev: "sha256:current", TargetBuild: "26A999", ProvenanceMode: "current"}
	appendTrajectoryEvent(huntlog.CueQueued, huntlog.CueAdmissionPayload{CueID: "agx-current", LeadKey: leadID, PassID: "pass-1", TargetBuild: "26A999"})
	appendTrajectoryEvent(huntlog.ThreatModelRecorded, huntlog.ThreatModelPayload{LeadID: leadID, Provenance: provenance})
	appendTrajectoryEvent(huntlog.EntryPointDiscovered, huntlog.EntryPointPayload{LeadID: leadID, EntryPointID: "entry-1", Provenance: provenance})
	appendTrajectoryEvent(huntlog.ContextEnriched, huntlog.ContextEnrichmentPayload{LeadID: leadID, EntryPointID: "entry-1", Provenance: provenance})
	appendTrajectoryEvent(huntlog.HypothesisGenerated, huntlog.HypothesisPayload{LeadID: leadID, HypothesisID: "hyp-1", Provenance: provenance})
	appendTrajectoryEvent(huntlog.HypothesisValidated, huntlog.HypothesisValidationPayload{HypothesisID: "hyp-1", ValidatorRole: "maker", EvidenceRefs: []string{"work/maker.json"}, Provenance: provenance})

	incomplete, err := checkResearchIntelTrajectory("agx-current", logPath)
	if err != nil {
		t.Fatal(err)
	}
	if incomplete.Complete {
		t.Fatalf("maker validation must not complete trajectory: %+v", incomplete)
	}
	if len(incomplete.Missing) != 1 || incomplete.Missing[0] != "hypothesis/validated" {
		t.Fatalf("missing=%v", incomplete.Missing)
	}

	appendTrajectoryEvent(huntlog.HypothesisValidated, huntlog.HypothesisValidationPayload{
		HypothesisID:  "hyp-1",
		ValidatorRole: "independent-redteam",
		EvidenceRefs:  []string{"work/checker.json"},
		Provenance:    provenance,
	})
	complete, err := checkResearchIntelTrajectory("agx-current", logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !complete.Complete || complete.ValidatorRole != "independent-redteam" {
		t.Fatalf("trajectory=%+v", complete)
	}
}

func TestResearchIntelTrajectoryDoesNotRetroactivelyGateLegacyCue(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	result, err := checkResearchIntelTrajectory("legacy-cue", logPath)
	if err != nil {
		t.Fatal(err)
	}
	if result.Admitted || !result.Complete {
		t.Fatalf("legacy result=%+v", result)
	}
}

func TestResearchIntelTrajectoryBuildAcceptance(t *testing.T) {
	old := researchIntelTrajectoryHostBuild
	defer func() { researchIntelTrajectoryHostBuild = old }()
	researchIntelTrajectoryHostBuild = func() string { return "26C5047e" }
	if !researchIntelTrajectoryBuildAccepted("26C5047e", "26B118") {
		t.Fatal("live host build must be accepted after build bump")
	}
	if !researchIntelTrajectoryBuildAccepted("26B118", "26B118") {
		t.Fatal("admitted build must still be accepted")
	}
	if researchIntelTrajectoryBuildAccepted("26A000", "26B118") || researchIntelTrajectoryBuildAccepted("", "26B118") {
		t.Fatal("unrelated or empty build must be rejected")
	}
	researchIntelTrajectoryHostBuild = func() string { return "" }
	if researchIntelTrajectoryBuildAccepted("", "") {
		t.Fatal("empty must never match empty")
	}
}

func TestResearchIntelKilledFPSatisfiesDead(t *testing.T) {
	rows := []learning.FalsePositive{{Lead: "L", Provenance: "B2", DisproofClass: "by-design-constant"}, {Lead: "M", Provenance: "B2", DisproofClass: "unknown"}}
	if !researchIntelKilledFPSatisfiesDead("dead", "L", rows, "B2") {
		t.Fatal("anchored live-build row must satisfy dead")
	}
	for name, ok := range map[string]bool{
		"covered":   researchIntelKilledFPSatisfiesDead("covered", "L", rows, "B2"),
		"old-build": researchIntelKilledFPSatisfiesDead("dead", "L", rows, "B3"),
		"unknown":   researchIntelKilledFPSatisfiesDead("dead", "M", rows, "B2"),
		"no-row":    researchIntelKilledFPSatisfiesDead("dead", "Z", rows, "B2"),
		"no-lead":   researchIntelKilledFPSatisfiesDead("dead", "", rows, "B2"),
	} {
		if ok {
			t.Fatalf("%s must not satisfy", name)
		}
	}
}

func TestResearchIntelSupersededByOpenEscalations(t *testing.T) {
	open := map[string]bool{"A": true, "B": true}
	if !researchIntelSupersededByOpenEscalations("A, B", open) {
		t.Fatal("all open must satisfy")
	}
	for name, l := range map[string]string{"empty": "", "blank": " , ", "missing": "A,C", "closed": "Z"} {
		if researchIntelSupersededByOpenEscalations(l, open) {
			t.Fatalf("%s must not satisfy", name)
		}
	}
}
