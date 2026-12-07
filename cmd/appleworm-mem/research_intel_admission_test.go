package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

func TestAdmitResearchIntelQueuesHighPriorityNewCuesOnce(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "intel.json")
	statePath := filepath.Join(dir, "state.json")
	admissionPath := filepath.Join(dir, "admission.json")
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	t.Setenv("APPLEWORM_HUNT_LOG", logPath)

	manifest := &intelligence.ResearchIntelManifest{
		Version:   "1",
		UpdatedAt: "2026-09-09T00:00:00Z",
		Sources: []intelligence.ResearchIntelSource{
			{ID: "source-a", Name: "Source A", URL: "https://example.test/a", Type: "repository", Trust: "primary", Refresh: "manual"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{ID: "high-new", Title: "High new", Priority: 95, Component: "AGX", Boundary: "userspace to coprocessor", BugClass: "kernel-primitive-conversion", HarnessIdea: "diff current firmware", ArtifactRequirement: "current-build trace", SourceIDs: []string{"source-a"}},
			{ID: "high-covered", Title: "High covered", Priority: 92, Component: "XNU", Boundary: "kernel", BugClass: "integer-overflow", HarnessIdea: "replay", ArtifactRequirement: "panic", SourceIDs: []string{"source-a"}},
			{ID: "low-new", Title: "Low new", Priority: 70, Component: "Parser", Boundary: "file", BugClass: "oob-read", HarnessIdea: "parse", ArtifactRequirement: "victim IPS", SourceIDs: []string{"source-a"}},
		},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	state := &intelligence.ResearchIntelState{Cues: map[string]intelligence.ResearchIntelCueMark{
		"high-covered": {Status: "covered", Evidence: "data/evidence.json"},
	}}

	result, err := admitResearchIntel(manifestPath, statePath, admissionPath, manifest, state, researchIntelAdmissionOptions{
		MinimumPriority: 90,
		TargetBuild:     "26A999",
		Now:             time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Queued != 1 || result.Eligible != 1 || result.AlreadyAdmitted != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if got := state.Cues["high-new"].Status; got != "needs-run" {
		t.Fatalf("high-new status=%q, want needs-run", got)
	}

	var admission researchIntelAdmissionManifest
	admissionRaw, err := os.ReadFile(admissionPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(admissionRaw, &admission); err != nil {
		t.Fatal(err)
	}
	if !admission.Complete || len(admission.Units) != 2 {
		t.Fatalf("manifest complete=%v units=%d, want true/2", admission.Complete, len(admission.Units))
	}
	if admission.Units[0].CueID != "high-new" || admission.Units[0].Status != "queued" {
		t.Fatalf("first unit=%+v", admission.Units[0])
	}
	if admission.Units[1].CueID != "high-covered" || admission.Units[1].Status != "covered" {
		t.Fatalf("second unit=%+v", admission.Units[1])
	}

	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	events, err := hl.ReadSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != string(huntlog.CueQueued) {
		t.Fatalf("events=%+v", events)
	}

	reloadedState, err := intelligence.LoadResearchIntelState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := admitResearchIntel(manifestPath, statePath, admissionPath, manifest, reloadedState, researchIntelAdmissionOptions{
		MinimumPriority: 90,
		TargetBuild:     "26A999",
		Now:             time.Date(2026, 9, 9, 12, 5, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Queued != 0 || second.AlreadyAdmitted != 1 {
		t.Fatalf("second result=%+v", second)
	}
	events, err = hl.ReadSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("duplicate admission events: %d", len(events))
	}
}

func TestAdmitResearchIntelRepairsStateFromExistingQueueEvent(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "intel.json")
	statePath := filepath.Join(dir, "state.json")
	admissionPath := filepath.Join(dir, "admission.json")
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	t.Setenv("APPLEWORM_HUNT_LOG", logPath)

	manifest := &intelligence.ResearchIntelManifest{
		Version:   "1",
		UpdatedAt: "2026-09-09T00:00:00Z",
		Sources: []intelligence.ResearchIntelSource{
			{ID: "source-a", Name: "Source A", URL: "https://example.test/a", Type: "repository", Trust: "primary", Refresh: "manual"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{ID: "queued-before-state", Title: "Queued", Priority: 95, Component: "AGX", Boundary: "coprocessor", BugClass: "state-confusion", HarnessIdea: "diff", ArtifactRequirement: "trace", SourceIDs: []string{"source-a"}},
		},
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(huntlog.CueAdmissionPayload{CueID: "queued-before-state", TargetBuild: "26A999"})
	if err := hl.Append(t.Context(), huntlog.HuntEvent{Type: string(huntlog.CueQueued), Payload: payload}); err != nil {
		t.Fatal(err)
	}
	state := &intelligence.ResearchIntelState{Cues: map[string]intelligence.ResearchIntelCueMark{}}
	result, err := admitResearchIntel(manifestPath, statePath, admissionPath, manifest, state, researchIntelAdmissionOptions{
		MinimumPriority: 90,
		TargetBuild:     "26A999",
		Now:             time.Date(2026, 9, 9, 13, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Queued != 0 || result.AlreadyAdmitted != 1 {
		t.Fatalf("result=%+v", result)
	}
	if got := state.Cues["queued-before-state"].Status; got != "needs-run" {
		t.Fatalf("repaired status=%q", got)
	}
	events, err := hl.ReadSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events=%d, want 1", len(events))
	}
}

func TestAdmitResearchIntelRequeuesCueOnNewTargetBuild(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "intel.json")
	statePath := filepath.Join(dir, "state.json")
	admissionPath := filepath.Join(dir, "admission.json")
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	t.Setenv("APPLEWORM_HUNT_LOG", logPath)
	manifest := &intelligence.ResearchIntelManifest{
		Version: "1",
		Sources: []intelligence.ResearchIntelSource{{ID: "source-a", Name: "Source A", URL: "https://example.test/a", Type: "repository", Trust: "primary", Refresh: "manual"}},
		Cues:    []intelligence.ResearchIntelCue{{ID: "build-reopened", Title: "Build reopened", Priority: 95, Component: "AGX", Boundary: "coprocessor", BugClass: "mitigation-bypass", ArtifactRequirement: "current-build trace", SourceIDs: []string{"source-a"}}},
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(huntlog.CueAdmissionPayload{CueID: "build-reopened", LeadKey: "research-intel-build-reopened", PassID: "old-pass", TargetBuild: "25G83"})
	if err := hl.Append(t.Context(), huntlog.HuntEvent{Type: string(huntlog.CueQueued), Payload: payload}); err != nil {
		t.Fatal(err)
	}
	state := &intelligence.ResearchIntelState{Cues: map[string]intelligence.ResearchIntelCueMark{}}
	result, err := admitResearchIntel(manifestPath, statePath, admissionPath, manifest, state, researchIntelAdmissionOptions{MinimumPriority: 90, TargetBuild: "26A999", Now: time.Date(2026, 9, 9, 14, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if result.Queued != 1 {
		t.Fatalf("queued=%d, want 1 for new target build", result.Queued)
	}
	events, err := hl.ReadSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("events=%d, want old and current admissions", len(events))
	}
}
