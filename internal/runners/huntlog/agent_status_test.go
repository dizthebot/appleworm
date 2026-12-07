package huntlog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProjectionAgentStatusTracksCVERediscoveryAndCapabilityDemands(t *testing.T) {
	l, _ := newTestLog(t)
	prov := ReviewProvenance{
		SourceRoot:     "fixture",
		SourceRev:      "sha256:source",
		TargetBuild:    "26A999",
		ProvenanceMode: "current",
	}
	events := []HuntEvent{
		{Type: string(AgentCVEBacktest), Payload: mustJSON(t, AgentCVEBacktestPayload{
			Schema:          "appleworm.agent.cve_backtest_result/v1",
			CaseID:          "rediscover-apfs",
			CVEID:           "CVE-2026-11111",
			AgentID:         "cve-miss-reviewer",
			TaskID:          "task-1",
			ExpectedAction:  "proposal",
			ObservedAction:  "proposal",
			Passed:          true,
			RequiredSignals: []string{"advisory-amendment", "typed-bug-class"},
			ObservedSignals: []string{"typed-bug-class", "advisory-amendment"},
			Provenance:      prov,
		})},
		{Type: string(AgentProposal), Payload: mustJSON(t, AgentProposalPayload{
			Schema:           "appleworm.agent.proposal/v1",
			ProposalID:       "proposal:cve-miss-reviewer:CVE-2026-11111",
			AgentID:          "cve-miss-reviewer",
			TaskID:           "task-1",
			Kind:             "cue",
			LeadKey:          "apple-cve-miss-review-cve-2026-11111",
			CVEID:            "CVE-2026-11111",
			Boundary:         "Apple parser boundary",
			Victim:           "HOLD until mapped",
			CheapFilter:      "typed fixture signals matched",
			Oracle:           "agentd validate-result",
			ExpectedArtifact: "cue/queued or hold",
			Provenance:       prov,
		})},
		{Type: string(AgentCVEBacktest), Payload: mustJSON(t, AgentCVEBacktestPayload{
			Schema:          "appleworm.agent.cve_backtest_result/v1",
			CaseID:          "miss-webkit",
			CVEID:           "CVE-2026-22222",
			AgentID:         "cve-miss-reviewer",
			TaskID:          "task-1",
			ExpectedAction:  "proposal",
			ObservedAction:  "miss",
			Passed:          false,
			RequiredSignals: []string{"advisory-amendment", "entrypoint-map"},
			ObservedSignals: []string{"advisory-amendment"},
			MissClass:       "missing-required-signal",
			Provenance:      prov,
		})},
		{Type: string(AgentCapabilityDemand), Payload: mustJSON(t, AgentCapabilityDemandPayload{
			Schema:      "appleworm.agent.capability_demand/v1",
			DemandID:    "demand:cve-miss-reviewer:CVE-2026-22222:ipsw-cache",
			AgentID:     "cve-miss-reviewer",
			TaskID:      "task-1",
			Capability:  "ipsw-cache",
			NeededFor:   "known-cve-rediscovery",
			CVEID:       "CVE-2026-22222",
			TargetBuild: "26A999",
			Blocking:    true,
			Reason:      "missing fixture input",
			Provenance:  prov,
		})},
		{Type: string(AgentTaskCompleted), Payload: mustJSON(t, AgentTaskResultPayload{
			Schema:         "appleworm.agent.task_result/v1",
			TaskID:         "task-1",
			AgentID:        "cve-miss-reviewer",
			Status:         "completed",
			EventsEmitted:  4,
			IdempotencyKey: "agentd/cve-miss-reviewer/task-1/hash",
			BatchSHA256:    "sha256:batch",
		})},
	}
	require.NoError(t, l.AppendBatch(context.Background(), events))

	target := filepath.Join(t.TempDir(), "agent_status.json")
	require.NoError(t, l.Project("agent_status", target))
	raw, err := os.ReadFile(target)
	require.NoError(t, err)
	var doc agentStatusDoc
	require.NoError(t, json.Unmarshal(raw, &doc))

	require.Equal(t, "appleworm.agent_status/v1", doc.Schema)
	require.Equal(t, int64(5), doc.LastSeq)
	require.Equal(t, int64(1), doc.Domains.CVEs.Proposals)
	require.Equal(t, int64(2), doc.Domains.CVEs.BacktestsTotal)
	require.Equal(t, int64(1), doc.Domains.CVEs.BacktestsPassed)
	require.Equal(t, int64(1), doc.Domains.CVEs.BacktestsFailed)
	require.ElementsMatch(t, []string{"CVE-2026-11111"}, doc.Domains.CVEs.RediscoveredCVEs)
	require.ElementsMatch(t, []string{"CVE-2026-22222"}, doc.Domains.CVEs.MissedCVEs)
	require.ElementsMatch(t, []string{"CVE-2026-11111"}, doc.Domains.CVEs.NeedsMissReview)
	require.ElementsMatch(t, []string{"CVE-2026-22222:entrypoint-map"}, doc.Domains.CVEs.RequiredSignalsMissing)
	require.Equal(t, int64(1), doc.Domains.Capabilities.OpenDemands)
	require.Len(t, doc.Domains.Capabilities.Demands, 1)
	require.Equal(t, "ipsw-cache", doc.Domains.Capabilities.Demands[0].Capability)
	require.Equal(t, int64(1), doc.Agents["cve-miss-reviewer"].TasksCompleted)
	require.False(t, doc.Domains.Packages.Present)
	require.Equal(t, "package-steward", doc.Domains.Packages.Source)
	require.False(t, doc.Domains.Escalation.Present)
	require.False(t, doc.Domains.Resources.Present)
	require.False(t, doc.Domains.Providers.Present)
	require.False(t, doc.Domains.Coverage.Present)
	require.False(t, doc.Domains.Audits.Present)
	require.Contains(t, doc.Sources, "event_log")
	require.Equal(t, "projection-derived", doc.Sources["event_log"].Provenance)
	require.False(t, doc.Platforms.MacOS.Present)
	require.False(t, doc.Platforms.IOS.Present)
	require.False(t, doc.Platforms.IPadOS.Present)
	require.NotEmpty(t, doc.Platforms.ProofGaps)
	require.True(t, doc.UI.Readonly)
	require.Equal(t, "127.0.0.1", doc.UI.Bind)
	require.Empty(t, doc.UI.MutationRoutes)
	require.Empty(t, doc.ProjectionErrors)
}

func TestProjectionAgentStatusMergesPlatformObservers(t *testing.T) {
	l, _ := newTestLog(t)
	prov := ReviewProvenance{SourceRoot: "fixture", SourceRev: "sha256:source", TargetBuild: "26A999", ProvenanceMode: "current"}
	events := []HuntEvent{
		{Type: string(AgentPlatformObservation), Payload: mustJSON(t, AgentPlatformObservationPayload{
			Schema:         "appleworm.agent.platform_observation/v1",
			AgentID:        "platform-artifact-indexer",
			TaskID:         "platform-artifacts-1",
			ObserverKind:   "artifacts",
			Source:         "fixture artifacts",
			SourceSHA256:   "sha256:1111111111111111111111111111111111111111111111111111111111111111",
			ProgressMarker: "artifact-hash:v1",
			Artifacts: []AgentPlatformArtifact{{
				ArtifactID:  "artifact:ios:26A999:ipsw",
				Kind:        "ipsw",
				Platform:    "ios",
				Product:     "iOS",
				Build:       "26A999",
				Path:        "fixtures/ios-ipsw.json",
				SHA256:      "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				ToolRev:     "fixture-v1",
				State:       "present",
				EvidenceRef: "fixture:ios-ipsw",
			}},
			Provenance: prov,
		})},
		{Type: string(AgentPlatformObservation), Payload: mustJSON(t, AgentPlatformObservationPayload{
			Schema:         "appleworm.agent.platform_observation/v1",
			AgentID:        "runtime-lane-observer",
			TaskID:         "runtime-lanes-1",
			ObserverKind:   "lanes",
			Source:         "fixture lanes",
			SourceSHA256:   "sha256:2222222222222222222222222222222222222222222222222222222222222222",
			ProgressMarker: "runtime-lanes:v1",
			Summaries: []AgentPlatformSummary{{
				Platform: "ios",
				Present:  true,
				State:    "simulator-only",
				Source:   "runtime-lane-observer",
			}},
			ExecutionLanes: []AgentPlatformExecutionLane{{
				LaneID:         "lane:ios:simulator:26A999",
				Lane:           "ios-simulator",
				Platform:       "ios",
				Build:          "26A999",
				State:          "available",
				DoesNotSatisfy: []string{"ios-physical"},
				ResourceKey:    "ios-simulator",
				EvidenceRef:    "fixture:ios-simulator",
			}},
			ProofGaps: []AgentPlatformProofGap{{
				Platform:      "ios",
				RequiredLane:  "ios-physical",
				AvailableLane: "ios-simulator",
				CapabilityKey: "ios-physical-device",
				State:         "missing",
				Reason:        "simulator cannot satisfy physical proof",
				EvidenceRef:   "fixture:ios-gap",
			}},
			Provenance: prov,
		})},
	}
	require.NoError(t, l.AppendBatch(context.Background(), events))

	target := filepath.Join(t.TempDir(), "agent_status.json")
	require.NoError(t, l.Project("agent_status", target))
	raw, err := os.ReadFile(target)
	require.NoError(t, err)
	var doc agentStatusDoc
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.True(t, doc.Platforms.IOS.Present)
	require.Len(t, doc.Platforms.Artifacts, 1)
	require.Equal(t, "artifact:ios:26A999:ipsw", doc.Platforms.Artifacts[0].ArtifactID)
	require.Len(t, doc.Platforms.ExecutionLanes, 1)
	require.Equal(t, "ios-simulator", doc.Platforms.ExecutionLanes[0].Lane)
	require.NotEmpty(t, doc.Platforms.ProofGaps)
}
