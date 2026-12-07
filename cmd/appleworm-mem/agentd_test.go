package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

func TestAgentdCVEBacktestRequiresTypedSignals(t *testing.T) {
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	fixture := agentdCVEBacktestInput{
		Schema:      agentdCVEBacktestSchema,
		SourceRoot:  prov.SourceRoot,
		SourceRev:   prov.SourceRev,
		TargetBuild: prov.TargetBuild,
		Cases: []agentdCVEBacktestCase{
			{
				CaseID:          "rediscover-apfs",
				CVEID:           "CVE-2026-11111",
				Product:         "macOS",
				Component:       "APFS",
				BugClass:        "oob-read",
				ExpectedAction:  "proposal",
				RequiredSignals: []string{"advisory-amendment", "typed-bug-class", "surface-map"},
				ObservedSignals: []string{"surface-map", "typed-bug-class", "advisory-amendment"},
			},
			{
				CaseID:          "miss-webkit",
				CVEID:           "CVE-2026-22222",
				Product:         "Safari",
				Component:       "WebKit",
				BugClass:        "uaf",
				ExpectedAction:  "proposal",
				RequiredSignals: []string{"advisory-amendment", "entrypoint-map"},
				ObservedSignals: []string{"advisory-amendment"},
			},
		},
	}
	events := agentdCVEBacktestEvents(fixture, "cve-miss-reviewer", "task-1", prov)
	if len(events) != 3 {
		t.Fatalf("events=%d, want 3: pass backtest + proposal + fail backtest", len(events))
	}
	var backtests, proposals int
	for _, ev := range events {
		switch ev.Type {
		case string(huntlog.AgentCVEBacktest):
			backtests++
		case string(huntlog.AgentProposal):
			proposals++
		}
	}
	if backtests != 2 || proposals != 1 {
		t.Fatalf("backtests=%d proposals=%d, want 2/1", backtests, proposals)
	}

	batch := testAgentdBatch(t, "agentd/cve-miss-reviewer/task-1/hash", events)
	validation := agentdValidateBatch(batch, agentdValidateOptions{
		AgentID:        "cve-miss-reviewer",
		TaskID:         "task-1",
		RegistryRev:    "sha256:registry",
		IdempotencyKey: "agentd/cve-miss-reviewer/task-1/hash",
	})
	if !validation.OK {
		t.Fatalf("valid cve backtest batch rejected: %+v", validation.Errors)
	}
}

func TestAgentdCVEBacktestCLIConsumesOfflineFixture(t *testing.T) {
	fixturePath := filepath.Join(repoRoot(t), "fixtures", "agentd", "known-cve-rediscovery", "fixture.json")
	outPath := filepath.Join(t.TempDir(), "result-batch.json")
	cmdAgentdCVEBacktest([]string{
		"-agent-id", "cve-miss-reviewer",
		"-task-id", "known-cve-fixture",
		"-registry-rev", "sha256:registry",
		"-input", fixturePath,
		"-output", outPath,
	})
	var batch agentdResultBatch
	if err := agentdReadJSON(outPath, &batch); err != nil {
		t.Fatal(err)
	}
	if batch.Schema != agentdResultBatchSchema {
		t.Fatalf("schema=%q", batch.Schema)
	}
	if batch.Idempotency.BatchSHA256 == "" {
		t.Fatal("batch hash missing")
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{
		AgentID:        "cve-miss-reviewer",
		TaskID:         "known-cve-fixture",
		RegistryRev:    "sha256:registry",
		IdempotencyKey: batch.Idempotency.Key,
	})
	if !validation.OK {
		t.Fatalf("fixture batch rejected: %+v", validation.Errors)
	}
	var backtests, proposals, demands int
	for _, ev := range batch.Events {
		switch ev.Type {
		case string(huntlog.AgentCVEBacktest):
			backtests++
		case string(huntlog.AgentProposal):
			proposals++
		case string(huntlog.AgentCapabilityDemand):
			demands++
		}
	}
	if backtests != 3 || proposals != 1 || demands != 1 {
		t.Fatalf("fixture emitted backtests/proposals/demands=%d/%d/%d, want 3/1/1", backtests, proposals, demands)
	}
}

func TestAgentdValidationRejectsSeqAndSensitiveRouting(t *testing.T) {
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	proposal := huntlog.AgentProposalPayload{
		Schema:           agentdProposalSchema,
		ProposalID:       "proposal:test:CVE-2026-33333",
		AgentID:          "advisory-watcher",
		TaskID:           "task-1",
		Kind:             "cue",
		LeadKey:          "apple-cve-miss-review-cve-2026-33333",
		CVEID:            "CVE-2026-33333",
		Boundary:         "Apple parser boundary",
		Victim:           "HOLD until mapped",
		CheapFilter:      "typed signal",
		Oracle:           "validator",
		ExpectedArtifact: "cue/queued or hold",
		Provenance:       prov,
	}
	raw, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	seq := int64(99)
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            "task-1",
			AgentID:           "advisory-watcher",
			Mode:              "observe",
			PermissionProfile: "readonly-public-net",
			RegistryRev:       "sha256:registry",
		},
		Idempotency: agentdIdempotency{Key: "agentd/advisory-watcher/task-1/hash", Producer: "test"},
		Provenance:  prov,
		Artifacts: []agentdArtifact{{
			ArtifactID: "target-dump",
			Path:       "work/agentd/target-dump.json",
			SHA256:     "sha256:abc",
			DataClass:  "target-sensitive",
		}},
		Events:        []agentdEvent{{Type: string(huntlog.AgentProposal), Payload: raw, Seq: &seq}},
		TerminalEvent: &agentdEvent{Type: string(huntlog.AgentTaskCompleted)},
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		t.Fatal(err)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		t.Fatal(err)
	}
	result := agentdValidateBatch(batch, agentdValidateOptions{RegistryRev: "sha256:registry", IdempotencyKey: batch.Idempotency.Key})
	if result.OK {
		t.Fatal("batch with seq and sensitive artifact was accepted")
	}
	codes := map[string]bool{}
	for _, e := range result.Errors {
		codes[e.Code] = true
	}
	if !codes["top-level-seq-forbidden"] || !codes["sensitive-routing"] {
		t.Fatalf("missing robust rejection codes: %+v", result.Errors)
	}
}

func TestAgentdValidationRejectsMissingTerminalAndLiveByDefault(t *testing.T) {
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            "task-1",
			AgentID:           "advisory-watcher",
			Mode:              "live",
			PermissionProfile: "readonly-local",
			RegistryRev:       "sha256:registry",
		},
		Idempotency: agentdIdempotency{Key: "agentd/advisory-watcher/task-1/hash", Producer: "test"},
		Provenance:  prov,
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		t.Fatal(err)
	}
	batch.Idempotency.BatchSHA256 = hash
	result := agentdValidateBatch(batch, agentdValidateOptions{RegistryRev: "sha256:registry", IdempotencyKey: batch.Idempotency.Key})
	if result.OK {
		t.Fatal("live batch without terminal event was accepted")
	}
	var sawTerminal, sawLiveDenied bool
	for _, e := range result.Errors {
		if e.Code == "schema-invalid" && strings.Contains(e.Detail, "terminal_event") {
			sawTerminal = true
		}
		if e.Code == "permission-denied" && strings.Contains(e.Detail, "live mode") {
			sawLiveDenied = true
		}
	}
	if !sawTerminal || !sawLiveDenied {
		t.Fatalf("missing terminal/live rejection: %+v", result.Errors)
	}
}

func TestAgentdAppendBatchIsIdempotentAndProjectsStatus(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	statusPath := filepath.Join(dir, "agent_status.json")
	batchPath := filepath.Join(dir, "batch.json")
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	proposal := huntlog.AgentProposalPayload{
		Schema:           agentdProposalSchema,
		ProposalID:       "proposal:test:CVE-2026-44444",
		AgentID:          "advisory-watcher",
		TaskID:           "task-1",
		Kind:             "cue",
		LeadKey:          "apple-cve-miss-review-cve-2026-44444",
		CVEID:            "CVE-2026-44444",
		Boundary:         "Apple parser boundary",
		Victim:           "HOLD until mapped",
		CheapFilter:      "typed advisory feature",
		Oracle:           "agentd validate-result",
		ExpectedArtifact: "cue/queued or hold",
		Provenance:       prov,
	}
	batch := testAgentdBatch(t, "agentd/advisory-watcher/task-1/hash", []agentdEvent{
		agentdTypedEvent(string(huntlog.AgentProposal), proposal),
	})
	if err := agentdWriteJSON(batchPath, batch); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		cmdAgentdAppendBatch([]string{
			"-idempotency-key", batch.Idempotency.Key,
			"-registry-rev", batch.Task.RegistryRev,
			"-input", batchPath,
			"-log", logPath,
			"-status-out", statusPath,
		})
	})
	var first agentdAppendResult
	if err := json.Unmarshal([]byte(out), &first); err != nil {
		t.Fatal(err)
	}
	if first.Status != "appended" || first.EventsAppended != 2 || !first.AgentStatusProjected {
		t.Fatalf("first append result = %+v", first)
	}
	statusRaw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(statusRaw), `"schema": "appleworm.agent_status/v1"`) || !strings.Contains(string(statusRaw), "CVE-2026-44444") {
		t.Fatalf("agent_status did not expose CVE proposal:\n%s", statusRaw)
	}

	out = captureStdout(t, func() {
		cmdAgentdAppendBatch([]string{
			"-idempotency-key", batch.Idempotency.Key,
			"-registry-rev", batch.Task.RegistryRev,
			"-input", batchPath,
			"-log", logPath,
			"-status-out", statusPath,
		})
	})
	var second agentdAppendResult
	if err := json.Unmarshal([]byte(out), &second); err != nil {
		t.Fatal(err)
	}
	if second.Status != "duplicate" || second.EventsAppended != 0 {
		t.Fatalf("second append result = %+v", second)
	}
}

func TestAgentdTraceExplainsTaskProposalAndCapabilityDemand(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	proposal := huntlog.AgentProposalPayload{
		Schema:           agentdProposalSchema,
		ProposalID:       "proposal:trace:CVE-2026-55555",
		AgentID:          "cve-miss-reviewer",
		TaskID:           "trace-task-1",
		Kind:             "cue",
		LeadKey:          "apple-cve-miss-review-cve-2026-55555",
		CVEID:            "CVE-2026-55555",
		Boundary:         "Apple parser boundary",
		Victim:           "HOLD until mapped",
		CheapFilter:      "typed signals",
		Oracle:           "agentd trace test",
		ExpectedArtifact: "cue/queued or hold",
		Provenance:       prov,
	}
	demand := huntlog.AgentCapabilityDemandPayload{
		Schema:           agentdCapabilitySchema,
		DemandID:         "demand:trace:CVE-2026-55555:ios-physical-device",
		AgentID:          "cve-miss-reviewer",
		TaskID:           "trace-task-1",
		Capability:       "ios-physical-device",
		NeededFor:        "known-cve-rediscovery",
		LeadKey:          proposal.LeadKey,
		CVEID:            proposal.CVEID,
		TargetBuild:      "26A999",
		Blocking:         true,
		ExpectedArtifact: "physical device lane available",
		Provenance:       prov,
	}
	decision := huntlog.AgentSchedulerDecisionPayload{
		Schema:     agentdSchedulerSchema,
		AgentID:    "cve-miss-reviewer",
		TaskID:     "trace-task-1",
		Decision:   "parked",
		Reason:     "missing physical device lane",
		LeadKey:    proposal.LeadKey,
		Provenance: prov,
	}
	batch := testAgentdBatch(t, "agentd/cve-miss-reviewer/trace-task-1/hash", []agentdEvent{
		agentdTypedEvent(string(huntlog.AgentProposal), proposal),
		agentdTypedEvent(string(huntlog.AgentCapabilityDemand), demand),
		agentdTypedEvent(string(huntlog.AgentSchedulerDecision), decision),
	})
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.AppendBatch(context.Background(), agentdHuntEvents(batch)); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-task", "trace-task-1", "-log", logPath}, `"status": "found"`},
		{[]string{"-proposal", proposal.ProposalID, "-log", logPath}, `"demand_id": "` + demand.DemandID + `"`},
		{[]string{"-capability", "ios-physical-device", "-log", logPath}, `"next_retry_condition": "physical device lane available"`},
	} {
		out := captureStdout(t, func() {
			cmdAgentdTrace(tc.args)
		})
		if !strings.Contains(out, `"schema": "appleworm.agentd.trace/v1"`) || !strings.Contains(out, tc.want) {
			t.Fatalf("trace output missing %q:\n%s", tc.want, out)
		}
	}
}

func TestAgentdTraceReportsNotFound(t *testing.T) {
	out := captureStdout(t, func() {
		cmdAgentdTrace([]string{"-task", "missing-task", "-log", filepath.Join(t.TempDir(), "hunt_events.jsonl")})
	})
	if !strings.Contains(out, `"status": "not-found"`) {
		t.Fatalf("trace should report not-found:\n%s", out)
	}
}

func TestAgentdRegistryRevLoadsDisabledRegistries(t *testing.T) {
	root := repoRoot(t)
	paths := agentdRegistryPaths{
		Agents:      filepath.Join(root, "config", "agentd-agents.yaml"),
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	}
	result := agentdLoadRegistryBundle(paths)
	if !result.OK {
		t.Fatalf("registry should validate: %+v", result.Errors)
	}
	if !strings.HasPrefix(result.RegistryRev, "sha256:") || len(result.Inputs) != 3 {
		t.Fatalf("bad registry revision result: %+v", result)
	}
	agents, _, err := loadAgentRegistry(paths.Agents)
	if err != nil {
		t.Fatal(err)
	}
	for id, agent := range agents.Agents {
		if agent.Enabled {
			t.Fatalf("agent %s is enabled by default", id)
		}
	}
	out := captureStdout(t, func() {
		cmdAgentdRegistryRev([]string{
			"-agents", paths.Agents,
			"-capsules", paths.Capsules,
			"-observables", paths.Observables,
		})
	})
	if !strings.Contains(out, `"schema": "appleworm.agentd.registry_rev/v1"`) || !strings.Contains(out, result.RegistryRev) {
		t.Fatalf("registry-rev output mismatch:\n%s", out)
	}
}

func TestAgentdRegistryRejectsEnabledAgentByDefault(t *testing.T) {
	root := repoRoot(t)
	tmp := t.TempDir()
	agentsPath := filepath.Join(tmp, "agentd-agents.yaml")
	raw, err := os.ReadFile(filepath.Join(root, "config", "agentd-agents.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	enabled := strings.Replace(string(raw), "  advisory-watcher:\n    enabled: false", "  advisory-watcher:\n    enabled: true", 1)
	if enabled == string(raw) {
		t.Fatal("test fixture did not flip advisory-watcher enabled flag")
	}
	if err := os.WriteFile(agentsPath, []byte(enabled), 0o600); err != nil {
		t.Fatal(err)
	}
	result := agentdLoadRegistryBundle(agentdRegistryPaths{
		Agents:      agentsPath,
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	})
	if result.OK || !agentdValidationCodes(result.Errors)["permission-denied"] {
		t.Fatalf("enabled agent should be rejected: %+v", result)
	}
}

func TestAgentdDoctorPassesDisabledParityObservers(t *testing.T) {
	root := repoRoot(t)
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	proposal := huntlog.AgentProposalPayload{
		Schema:           agentdProposalSchema,
		ProposalID:       "proposal:doctor:CVE-2026-66666",
		AgentID:          "cve-miss-reviewer",
		TaskID:           "doctor-task-1",
		Kind:             "cue",
		LeadKey:          "apple-cve-miss-review-cve-2026-66666",
		CVEID:            "CVE-2026-66666",
		Boundary:         "Apple parser boundary",
		Victim:           "HOLD until mapped",
		CheapFilter:      "typed signals",
		Oracle:           "agentd doctor test",
		ExpectedArtifact: "cue/queued or hold",
		Provenance:       prov,
	}
	batch := testAgentdBatch(t, "agentd/cve-miss-reviewer/doctor-task-1/hash", []agentdEvent{agentdTypedEvent(string(huntlog.AgentProposal), proposal)})
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.AppendBatch(context.Background(), agentdHuntEvents(batch)); err != nil {
		t.Fatal(err)
	}
	result := agentdRunDoctor("all", logPath, agentdRegistryPaths{
		Agents:      filepath.Join(root, "config", "agentd-agents.yaml"),
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	})
	if !result.OK {
		t.Fatalf("doctor should pass with disabled parity observers: %+v", result)
	}
	foundParityDetail := false
	for _, check := range result.Checks {
		if check.Name == "agentd domain parity" && check.Status == "pass" && strings.Contains(check.Detail, "disabled by registry") && len(check.Warnings) == 0 {
			foundParityDetail = true
		}
	}
	if !foundParityDetail {
		t.Fatalf("doctor did not report disabled parity detail without warnings: %+v", result.Checks)
	}
	parityOnly := agentdRunDoctor("domain-parity", logPath, agentdRegistryPaths{
		Agents:      filepath.Join(root, "config", "agentd-agents.yaml"),
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	})
	if !parityOnly.OK || len(parityOnly.Checks) != 1 || parityOnly.Checks[0].Name != "agentd domain parity" {
		t.Fatalf("domain-parity selector should run only parity check: %+v", parityOnly)
	}
	if parityOnly.Checks[0].Status != "pass" || len(parityOnly.Checks[0].Warnings) != 0 {
		t.Fatalf("domain-parity disabled state should pass without warnings: %+v", parityOnly)
	}
}

func TestAgentdDoctorWarnsPartialParityObservations(t *testing.T) {
	root := repoRoot(t)
	fixturePath := filepath.Join(root, "fixtures", "agentd", "parity-domains", "fixture.json")
	outPath := filepath.Join(t.TempDir(), "packages-batch.json")
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	cmdAgentdParityFixture([]string{
		"-domain", "packages",
		"-registry-rev", "sha256:registry",
		"-input", fixturePath,
		"-output", outPath,
	})
	var batch agentdResultBatch
	if err := agentdReadJSON(outPath, &batch); err != nil {
		t.Fatal(err)
	}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.AppendBatch(context.Background(), agentdHuntEvents(batch)); err != nil {
		t.Fatal(err)
	}
	doctor := agentdRunDoctor("domain-parity", logPath, agentdRegistryPaths{
		Agents:      filepath.Join(root, "config", "agentd-agents.yaml"),
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	})
	if !doctor.OK || len(doctor.Checks) != 1 {
		t.Fatalf("domain parity doctor failed unexpectedly: %+v", doctor)
	}
	check := doctor.Checks[0]
	if check.Status != "warn" || len(check.Warnings) == 0 {
		t.Fatalf("partial parity observations should warn: %+v", doctor)
	}
	for _, warning := range check.Warnings {
		if strings.HasPrefix(warning, "packages ") {
			t.Fatalf("observed packages domain should not warn: %+v", check.Warnings)
		}
	}
}

func TestAgentdDoctorFailsPermissionDrift(t *testing.T) {
	root := repoRoot(t)
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.Append(context.Background(), huntlog.HuntEvent{
		Type:    string(huntlog.PocScheduled),
		Payload: json.RawMessage(`{"agent_id":"advisory-watcher","task_id":"bad-task"}`),
	}); err != nil {
		t.Fatal(err)
	}
	result := agentdRunDoctor("permission drift", logPath, agentdRegistryPaths{
		Agents:      filepath.Join(root, "config", "agentd-agents.yaml"),
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	})
	if result.OK || len(result.Checks) != 1 || result.Checks[0].Status != "fail" {
		t.Fatalf("permission drift should fail: %+v", result)
	}
}

func TestAgentdParityFixturePopulatesAllDomainCounters(t *testing.T) {
	root := repoRoot(t)
	fixturePath := filepath.Join(root, "fixtures", "agentd", "parity-domains", "fixture.json")
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	statusPath := filepath.Join(t.TempDir(), "agent_status.json")
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	domains := []string{"packages", "escalation", "resources", "providers", "coverage", "audits"}
	packageTaskID := ""
	for _, domain := range domains {
		outPath := filepath.Join(t.TempDir(), domain+"-batch.json")
		cmdAgentdParityFixture([]string{
			"-domain", domain,
			"-registry-rev", "sha256:registry",
			"-input", fixturePath,
			"-output", outPath,
		})
		var batch agentdResultBatch
		if err := agentdReadJSON(outPath, &batch); err != nil {
			t.Fatal(err)
		}
		validation := agentdValidateBatch(batch, agentdValidateOptions{
			AgentID:        batch.Task.AgentID,
			TaskID:         batch.Task.TaskID,
			RegistryRev:    "sha256:registry",
			IdempotencyKey: batch.Idempotency.Key,
		})
		if !validation.OK {
			t.Fatalf("%s parity batch rejected: %+v", domain, validation.Errors)
		}
		if domain == "packages" {
			packageTaskID = batch.Task.TaskID
		}
		if err := hl.AppendBatch(context.Background(), agentdHuntEvents(batch)); err != nil {
			t.Fatal(err)
		}
	}
	if err := hl.Project("agent_status", statusPath); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Schema  string `json:"schema"`
		Domains struct {
			Packages struct {
				Present  bool             `json:"present"`
				Counters map[string]int64 `json:"counters"`
			} `json:"packages"`
			Escalation struct {
				Present bool `json:"present"`
			} `json:"escalation"`
			Resources struct {
				Present bool `json:"present"`
			} `json:"resources"`
			Providers struct {
				Present bool `json:"present"`
			} `json:"providers"`
			Coverage struct {
				Present bool `json:"present"`
			} `json:"coverage"`
			Audits struct {
				Present bool `json:"present"`
			} `json:"audits"`
		} `json:"domains"`
	}
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if !status.Domains.Packages.Present || status.Domains.Packages.Counters["lint_blockers"] != 1 {
		t.Fatalf("packages domain not projected with counters:\n%s", raw)
	}
	if !status.Domains.Escalation.Present || !status.Domains.Resources.Present || !status.Domains.Providers.Present || !status.Domains.Coverage.Present || !status.Domains.Audits.Present {
		t.Fatalf("not all parity domains present:\n%s", raw)
	}
	doctor := agentdRunDoctor("domain-parity", logPath, agentdRegistryPaths{
		Agents:      filepath.Join(root, "config", "agentd-agents.yaml"),
		Capsules:    filepath.Join(root, "config", "agentd-capsules.yaml"),
		Observables: filepath.Join(root, "config", "agentd-observables.yaml"),
	})
	if !doctor.OK || len(doctor.Checks) != 1 || doctor.Checks[0].Status != "pass" {
		t.Fatalf("domain parity should pass after fixture replay: %+v", doctor)
	}
	trace := agentdBuildTrace("task", packageTaskID, mustReadEvents(t, hl))
	if trace.Status != "found" || len(trace.Timeline) == 0 || trace.Timeline[0].Domain != "packages" {
		t.Fatalf("parity trace missing domain observation: %+v", trace)
	}
}

func TestAgentdPlatformFixtureProjectsProofLanesAndDemands(t *testing.T) {
	root := repoRoot(t)
	fixturePath := filepath.Join(root, "fixtures", "agentd", "platform-lanes", "fixture.json")
	outPath := filepath.Join(t.TempDir(), "platform-batch.json")
	logPath := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	statusPath := filepath.Join(t.TempDir(), "agent_status.json")
	cmdAgentdPlatformFixture([]string{
		"-observer", "proof-lanes",
		"-registry-rev", "sha256:registry",
		"-input", fixturePath,
		"-output", outPath,
	})
	var batch agentdResultBatch
	if err := agentdReadJSON(outPath, &batch); err != nil {
		t.Fatal(err)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{
		AgentID:        "runtime-lane-observer",
		TaskID:         batch.Task.TaskID,
		RegistryRev:    "sha256:registry",
		IdempotencyKey: batch.Idempotency.Key,
	})
	if !validation.OK {
		t.Fatalf("platform batch rejected: %+v", validation.Errors)
	}
	var observations, demands int
	for _, ev := range batch.Events {
		switch ev.Type {
		case string(huntlog.AgentPlatformObservation):
			observations++
		case string(huntlog.AgentCapabilityDemand):
			demands++
		}
	}
	if observations != 1 || demands != 3 {
		t.Fatalf("platform fixture emitted observations/demands=%d/%d, want 1/3", observations, demands)
	}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.AppendBatch(context.Background(), agentdHuntEvents(batch)); err != nil {
		t.Fatal(err)
	}
	if err := hl.Project("agent_status", statusPath); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Platforms struct {
			MacOS struct {
				Present bool `json:"present"`
			} `json:"macos"`
			IOS struct {
				Present bool `json:"present"`
			} `json:"ios"`
			IPadOS struct {
				Present bool `json:"present"`
			} `json:"ipados"`
			ExecutionLanes []huntlog.AgentPlatformExecutionLane `json:"execution_lanes"`
			ProofGaps      []huntlog.AgentPlatformProofGap      `json:"proof_gaps"`
		} `json:"platforms"`
		Domains struct {
			Capabilities struct {
				OpenDemands int64 `json:"open_demands"`
				Demands     []struct {
					Capability string `json:"capability"`
					Blocking   bool   `json:"blocking"`
				} `json:"demands"`
			} `json:"capabilities"`
		} `json:"domains"`
	}
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if !status.Platforms.MacOS.Present || !status.Platforms.IOS.Present || !status.Platforms.IPadOS.Present {
		t.Fatalf("platform summaries not projected:\n%s", raw)
	}
	if !agentdStatusHasProofGap(status.Platforms.ProofGaps, "ios", "ios-physical-device", "missing") {
		t.Fatalf("ios physical proof gap missing:\n%s", raw)
	}
	if !agentdStatusHasExecutionLane(status.Platforms.ExecutionLanes, "ios-simulator", "ios-physical") {
		t.Fatalf("ios simulator lane did not preserve does_not_satisfy:\n%s", raw)
	}
	if status.Domains.Capabilities.OpenDemands != 3 || !agentdStatusHasCapabilityDemand(status.Domains.Capabilities.Demands, "ios-physical-device") {
		t.Fatalf("platform proof gaps did not open capability demands:\n%s", raw)
	}
	trace := agentdBuildTrace("capability", "ios-physical-device", mustReadEvents(t, hl))
	foundIOSBlocker := false
	for _, blocker := range trace.Blockers {
		if strings.Contains(blocker.ID, "ios-physical-device") {
			foundIOSBlocker = true
		}
	}
	if trace.Status != "found" || !foundIOSBlocker {
		t.Fatalf("platform trace missing capability blocker: %+v", trace)
	}
}

func agentdStatusHasProofGap(gaps []huntlog.AgentPlatformProofGap, platform, capability, state string) bool {
	for _, gap := range gaps {
		if gap.Platform == platform && gap.CapabilityKey == capability && gap.State == state {
			return true
		}
	}
	return false
}

func agentdStatusHasExecutionLane(lanes []huntlog.AgentPlatformExecutionLane, laneName, missingLane string) bool {
	for _, lane := range lanes {
		if lane.Lane != laneName {
			continue
		}
		for _, item := range lane.DoesNotSatisfy {
			if item == missingLane {
				return true
			}
		}
	}
	return false
}

func agentdStatusHasCapabilityDemand(demands []struct {
	Capability string `json:"capability"`
	Blocking   bool   `json:"blocking"`
}, capability string) bool {
	for _, demand := range demands {
		if demand.Capability == capability && demand.Blocking {
			return true
		}
	}
	return false
}

func TestAgentdReviewFixtureEmitsOrderedReviewLaneAndManifestComplete(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "review-batch.json")
	logPath := filepath.Join(dir, "hunt_events.jsonl")
	manifestPath := filepath.Join(dir, "review_manifest.json")
	fixturePath := filepath.Join(repoRoot(t), "fixtures", "agentd", "review-lanes", "fixture.json")

	cmdAgentdReviewFixture([]string{
		"-agent-id", "review-lane-importer",
		"-task-id", "review-fixture-test",
		"-registry-rev", "sha256:registry",
		"-input", fixturePath,
		"-case", "complete-usb-oob-read",
		"-output", outPath,
	})

	var batch agentdResultBatch
	if err := agentdReadJSON(outPath, &batch); err != nil {
		t.Fatal(err)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{
		AgentID:        "review-lane-importer",
		TaskID:         "review-fixture-test",
		RegistryRev:    "sha256:registry",
		IdempotencyKey: batch.Idempotency.Key,
	})
	if !validation.OK {
		t.Fatalf("review fixture validation failed: %+v", validation.Errors)
	}

	wantTypes := []string{
		string(huntlog.AgentProposal),
		string(huntlog.CueDiscovered),
		string(huntlog.CueQueued),
		string(huntlog.ThreatModelRecorded),
		string(huntlog.EntryPointDiscovered),
		string(huntlog.ContextEnriched),
		string(huntlog.HypothesisGenerated),
		string(huntlog.HypothesisValidated),
	}
	gotTypes := agentdTestEventTypes(batch.Events)
	if strings.Join(gotTypes, "\n") != strings.Join(wantTypes, "\n") {
		t.Fatalf("event order:\n got %v\nwant %v", gotTypes, wantTypes)
	}
	for _, typ := range gotTypes {
		if agentdTestForbiddenProofEvent(typ) {
			t.Fatalf("review fixture emitted proof event %s", typ)
		}
	}

	hl, err := huntlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hl.AppendBatch(context.Background(), agentdHuntEvents(batch)); err != nil {
		t.Fatal(err)
	}
	if err := hl.Project("review_manifest", manifestPath); err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		CompleteUnits   int `json:"complete_units"`
		IncompleteUnits int `json:"incomplete_units"`
		Units           []struct {
			CueID         string   `json:"cue_id"`
			LeadID        string   `json:"lead_id"`
			Complete      bool     `json:"complete"`
			MissingStages []string `json:"missing_stages"`
		} `json:"units"`
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.CompleteUnits != 1 || manifest.IncompleteUnits != 0 || len(manifest.Units) != 1 || !manifest.Units[0].Complete {
		t.Fatalf("review manifest not complete:\n%s", raw)
	}
	if manifest.Units[0].LeadID != "usb-billboard-short-descriptor-count" || len(manifest.Units[0].MissingStages) != 0 {
		t.Fatalf("review manifest wrong unit:\n%s", raw)
	}

	trace := agentdBuildTrace("lead", "usb-billboard-short-descriptor-count", mustReadEvents(t, hl))
	if trace.Status != "found" || len(trace.AdmissionBridge) != 1 {
		t.Fatalf("trace missing admission bridge: %+v", trace)
	}
	traceTypes := agentdTraceEventTypes(trace.Timeline)
	if !agentdTestHasType(traceTypes, string(huntlog.HypothesisValidated)) {
		t.Fatalf("trace lost independent validation tail: %v", traceTypes)
	}
}

func TestAgentdReviewFixtureHeldDoesNotEmitReviewLane(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "held-batch.json")
	fixturePath := filepath.Join(repoRoot(t), "fixtures", "agentd", "review-lanes", "fixture.json")

	cmdAgentdReviewFixture([]string{
		"-agent-id", "review-lane-importer",
		"-task-id", "review-fixture-held",
		"-registry-rev", "sha256:registry",
		"-input", fixturePath,
		"-case", "stale-provenance-held",
		"-output", outPath,
	})

	var batch agentdResultBatch
	if err := agentdReadJSON(outPath, &batch); err != nil {
		t.Fatal(err)
	}
	validation := agentdValidateBatch(batch, agentdValidateOptions{
		AgentID:        "review-lane-importer",
		TaskID:         "review-fixture-held",
		RegistryRev:    "sha256:registry",
		IdempotencyKey: batch.Idempotency.Key,
	})
	if !validation.OK {
		t.Fatalf("held fixture validation failed: %+v", validation.Errors)
	}
	gotTypes := agentdTestEventTypes(batch.Events)
	wantTypes := []string{string(huntlog.AgentProposal), string(huntlog.AgentSchedulerDecision)}
	if strings.Join(gotTypes, "\n") != strings.Join(wantTypes, "\n") {
		t.Fatalf("held event order:\n got %v\nwant %v", gotTypes, wantTypes)
	}
	if batch.TerminalEvent == nil || batch.TerminalEvent.Type != string(huntlog.AgentNoChange) {
		t.Fatalf("held fixture terminal=%+v, want agent/nochange", batch.TerminalEvent)
	}
}

func TestAgentdReviewValidationRejectsGate0Ready(t *testing.T) {
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	batch := testAgentdReviewBatch(t, []agentdEvent{agentdTypedEvent(string(huntlog.HypothesisValidated), huntlog.HypothesisValidationPayload{
		HypothesisID:       "hyp:gate0-forbidden",
		ValidatorRole:      "independent-review-checker",
		Verdict:            "admit-verification",
		EvidenceRefs:       []string{"fixtures/agentd/review-lanes/fixture.json#gate0-forbidden"},
		RequiredNextAction: "run normal APPLEWORM Gate-0 verifier",
		AdmitsVerification: true,
		Gate0Ready:         true,
		Provenance:         prov,
	})})
	result := agentdValidateBatch(batch, agentdValidateOptions{RegistryRev: batch.Task.RegistryRev, IdempotencyKey: batch.Idempotency.Key})
	if result.OK {
		t.Fatal("Gate0Ready review-lane validation accepted")
	}
	codes := agentdValidationCodes(result.Errors)
	if !codes["permission-denied"] {
		t.Fatalf("missing permission-denied for Gate0Ready: %+v", result.Errors)
	}
}

func TestAgentdReviewValidationRejectsStaleProposalProvenance(t *testing.T) {
	batch := testAgentdReviewBatch(t, []agentdEvent{agentdTypedEvent(string(huntlog.AgentProposal), huntlog.AgentProposalPayload{
		Schema:           agentdProposalSchema,
		ProposalID:       "proposal:review-lane-importer:stale",
		AgentID:          "review-lane-importer",
		TaskID:           "review-task-1",
		Kind:             "cue",
		LeadKey:          "stale-review-proposal",
		Boundary:         "not admitted",
		Victim:           "not admitted",
		CheapFilter:      "reject stale provenance",
		Oracle:           "validator",
		ExpectedArtifact: "current source/build provenance",
		Provenance: huntlog.ReviewProvenance{
			SourceRoot:     "fixture",
			SourceRev:      "sha256:old",
			TargetBuild:    "26A999",
			ProvenanceMode: "stale",
		},
	})})
	result := agentdValidateBatch(batch, agentdValidateOptions{RegistryRev: batch.Task.RegistryRev, IdempotencyKey: batch.Idempotency.Key})
	if result.OK {
		t.Fatal("stale proposal provenance accepted")
	}
	codes := agentdValidationCodes(result.Errors)
	if !codes["stale-provenance"] {
		t.Fatalf("missing stale-provenance for proposal: %+v", result.Errors)
	}
}

func testAgentdReviewBatch(t *testing.T, events []agentdEvent) agentdResultBatch {
	t.Helper()
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            "review-task-1",
			AgentID:           "review-lane-importer",
			RunID:             "review-run-1",
			Mode:              "admit",
			PermissionProfile: "admit-only",
			RegistryRev:       "sha256:registry",
		},
		Idempotency:   agentdIdempotency{Key: "agentd/review-lane-importer/review-task-1/hash", Producer: "test"},
		Provenance:    prov,
		Events:        events,
		TerminalEvent: &agentdEvent{Type: string(huntlog.AgentTaskCompleted)},
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		t.Fatal(err)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		t.Fatal(err)
	}
	return batch
}

func agentdTestEventTypes(events []agentdEvent) []string {
	types := make([]string, 0, len(events))
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	return types
}

func agentdTraceEventTypes(events []agentdTraceEvent) []string {
	types := make([]string, 0, len(events))
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	return types
}

func agentdTestHasType(types []string, want string) bool {
	for _, typ := range types {
		if typ == want {
			return true
		}
	}
	return false
}

func agentdTestForbiddenProofEvent(typ string) bool {
	return strings.HasPrefix(typ, "poc/") ||
		strings.HasPrefix(typ, "fuzz/") ||
		typ == string(huntlog.ArtifactRecorded) ||
		typ == string(huntlog.VerdictRecorded)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found while searching for repo root")
		}
		dir = parent
	}
}

func agentdValidationCodes(errors []agentdValidationError) map[string]bool {
	codes := map[string]bool{}
	for _, err := range errors {
		codes[err.Code] = true
	}
	return codes
}

func mustReadEvents(t *testing.T, log huntlog.Log) []huntlog.HuntEvent {
	t.Helper()
	events, err := log.ReadSince(0)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func testAgentdBatch(t *testing.T, key string, events []agentdEvent) agentdResultBatch {
	t.Helper()
	prov := huntlog.ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	batch := agentdResultBatch{
		Schema: agentdResultBatchSchema,
		Task: agentdTask{
			TaskID:            "task-1",
			AgentID:           "cve-miss-reviewer",
			RunID:             "run-1",
			Mode:              "sim",
			PermissionProfile: "readonly-local",
			RegistryRev:       "sha256:registry",
		},
		Idempotency:   agentdIdempotency{Key: key, Producer: "test"},
		Provenance:    prov,
		Events:        events,
		TerminalEvent: &agentdEvent{Type: string(huntlog.AgentTaskCompleted)},
	}
	if len(events) == 1 {
		var proposal huntlog.AgentProposalPayload
		if json.Unmarshal(events[0].Payload, &proposal) == nil && proposal.AgentID != "" {
			batch.Task.AgentID = proposal.AgentID
			batch.Task.TaskID = proposal.TaskID
		}
	}
	hash, err := agentdBatchHash(batch)
	if err != nil {
		t.Fatal(err)
	}
	batch.Idempotency.BatchSHA256 = hash
	if err := agentdSetTerminalPayload(&batch, hash); err != nil {
		t.Fatal(err)
	}
	return batch
}
