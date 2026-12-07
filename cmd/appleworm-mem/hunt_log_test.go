package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

func TestDefaultHuntLogProjectionTarget(t *testing.T) {
	got, ok := defaultHuntLogProjectionTarget(filepath.Join("tmp", "hunt_events.jsonl"), "primitive_graph")
	if !ok {
		t.Fatal("primitive_graph target not recognized")
	}
	if got != filepath.Join("tmp", "primitive_graph.json") {
		t.Fatalf("target=%q", got)
	}
	if _, ok := defaultHuntLogProjectionTarget("hunt_events.jsonl", "missing"); ok {
		t.Fatal("unknown projection accepted")
	}
}

func TestCmdHuntLogProjectPrimitiveGraph(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(huntlog.ThreatModelPayload{
		LeadID:        "lead-a",
		Surface:       "QuickLook",
		Boundary:      "file to victim",
		Victim:        "QuickLookThumbnailsAgent",
		AttackerInput: "file bytes",
		Provenance: huntlog.ReviewProvenance{
			SourceRev:      "sha256:source",
			TargetBuild:    "25G76",
			ProvenanceMode: "current",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.Append(context.Background(), huntlog.HuntEvent{Type: string(huntlog.ThreatModelRecorded), Payload: payload}); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		cmdHuntLog([]string{"project", "-name", "primitive_graph", "-log", logPath})
	})
	if !strings.Contains(out, "projected primitive_graph") {
		t.Fatalf("output=%q", out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "primitive_graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"lead_id": "lead-a"`) {
		t.Fatalf("primitive graph missing lead: %s", raw)
	}
}

func TestCmdHuntLogAppendProjectsAgentStatus(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	out := captureStdout(t, func() {
		cmdHuntLog([]string{
			"append",
			"-type", "audit/tick",
			"-payload", `{"cycle":7}`,
			"-log", logPath,
			"-project", "self_audit_state,agent_status",
		})
	})
	var result huntLogAppendResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("append result is not JSON: %v\n%s", err, out)
	}
	if !result.Appended || result.Type != "audit/tick" {
		t.Fatalf("append result = %+v", result)
	}
	if strings.Join(result.Projected, ",") != "self_audit_state,agent_status" {
		t.Fatalf("projected = %#v", result.Projected)
	}
	logRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logRaw), `"type":"audit/tick"`) && !strings.Contains(string(logRaw), `"type": "audit/tick"`) {
		t.Fatalf("hunt log missing audit tick: %s", logRaw)
	}
	stateRaw, err := os.ReadFile(filepath.Join(dir, "self_audit_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stateRaw), `"cycle": 7`) {
		t.Fatalf("self_audit_state missing cycle: %s", stateRaw)
	}
	statusRaw, err := os.ReadFile(filepath.Join(dir, "agent_status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(statusRaw), `"schema": "appleworm.agent_status/v1"`) || !strings.Contains(string(statusRaw), `"readonly": true`) {
		t.Fatalf("agent_status missing UI contract: %s", statusRaw)
	}
}

func TestCmdHuntLogAppendProjectsModelBenchRuns(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	out := captureStdout(t, func() {
		cmdHuntLog([]string{
			"append",
			"-type", "model_outcome/recorded",
			"-payload", `{"schema":"appleworm.model_outcome/v1","run_id":"bench-a","bench_id":"known-cves","case_id":"case-1","run_index":1,"backend":"codex","model":"gpt-test","task_class":"queue-kind:high-reward-lead","combo":"codex+gpt-test+high-reward","outcome":"miss","false_negative":true,"candidate_findings":1,"total_tool_calls":6,"repeated_tool_calls":2,"prerequisite_overclaim":true,"started_unix":1800000000}`,
			"-log", logPath,
			"-project", "model_bench_runs",
		})
	})
	var result huntLogAppendResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("append result is not JSON: %v\n%s", err, out)
	}
	if !result.Appended || strings.Join(result.Projected, ",") != "model_bench_runs" {
		t.Fatalf("append result = %+v", result)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "model_bench_runs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema         string `json:"schema"`
		ReviewRequired []struct {
			Combo                  string  `json:"combo"`
			FalseNegatives         int64   `json:"false_negatives"`
			PrerequisiteOverclaims int64   `json:"prerequisite_overclaims"`
			DuplicateToolCallRate  float64 `json:"duplicate_tool_call_rate"`
		} `json:"review_required"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("model_bench_runs invalid JSON: %v\n%s", err, raw)
	}
	if doc.Schema != "appleworm.model_bench_runs/v1" || len(doc.ReviewRequired) != 1 {
		t.Fatalf("unexpected model bench doc: %s", raw)
	}
	if doc.ReviewRequired[0].Combo != "codex+gpt-test+high-reward" || doc.ReviewRequired[0].FalseNegatives != 1 || doc.ReviewRequired[0].PrerequisiteOverclaims != 1 || doc.ReviewRequired[0].DuplicateToolCallRate != 0.333 {
		t.Fatalf("unexpected model bench summary: %+v", doc.ReviewRequired[0])
	}
}

func TestHuntLogReuseExistingProjectionOnlyForFreshLockContention(t *testing.T) {
	target := filepath.Join(t.TempDir(), "agent_status.json")
	if err := os.WriteFile(target, []byte(`{"schema":"appleworm.agent_status/v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lockErr := errors.New("huntlog: lock data/hunt_events.jsonl.lock: context deadline exceeded")
	if !huntLogReuseExistingProjection(target, time.Minute, lockErr) {
		t.Fatal("fresh valid projection should be reusable for lock contention")
	}
	if huntLogReuseExistingProjection(target, time.Minute, errors.New("huntlog: parse failed")) {
		t.Fatal("non-lock projection errors must not reuse existing output")
	}
	if huntLogReuseExistingProjection(target, -time.Second, lockErr) {
		t.Fatal("disabled reuse must not accept existing output")
	}
}
