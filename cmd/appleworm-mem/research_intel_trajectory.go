package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

type researchIntelTrajectoryResult struct {
	CueID         string           `json:"cue_id"`
	LeadKey       string           `json:"lead_key,omitempty"`
	TargetBuild   string           `json:"target_build,omitempty"`
	Admitted      bool             `json:"admitted"`
	Complete      bool             `json:"complete"`
	Missing       []string         `json:"missing,omitempty"`
	StageSequence map[string]int64 `json:"stage_sequence,omitempty"`
	ValidatorRole string           `json:"validator_role,omitempty"`
	EvidenceRefs  []string         `json:"evidence_refs,omitempty"`
}

func checkResearchIntelTrajectory(cueID, logPath string) (researchIntelTrajectoryResult, error) {
	result := researchIntelTrajectoryResult{
		CueID:         strings.TrimSpace(cueID),
		StageSequence: map[string]int64{},
	}
	if result.CueID == "" {
		return result, fmt.Errorf("cue id required")
	}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		return result, err
	}
	events, err := hl.ReadSince(0)
	if err != nil {
		return result, err
	}

	hypothesisIDs := map[string]bool{}
	for _, event := range events {
		switch huntlog.EventType(event.Type) {
		case huntlog.CueQueued:
			var payload huntlog.CueAdmissionPayload
			if json.Unmarshal(event.Payload, &payload) != nil || payload.CueID != result.CueID || strings.TrimSpace(payload.PassID) == "" {
				continue
			}
			result.Admitted = true
			result.LeadKey = payload.LeadKey
			result.TargetBuild = payload.TargetBuild
			result.StageSequence["cue/queued"] = event.Seq
		case huntlog.ThreatModelRecorded:
			var payload huntlog.ThreatModelPayload
			if json.Unmarshal(event.Payload, &payload) == nil && payload.LeadID == result.LeadKey && currentResearchIntelTrajectoryProvenance(payload.Provenance, result.TargetBuild) {
				recordFirstTrajectoryStage(result.StageSequence, "threat_model/recorded", event.Seq)
			}
		case huntlog.EntryPointDiscovered:
			var payload huntlog.EntryPointPayload
			if json.Unmarshal(event.Payload, &payload) == nil && payload.LeadID == result.LeadKey && currentResearchIntelTrajectoryProvenance(payload.Provenance, result.TargetBuild) {
				recordFirstTrajectoryStage(result.StageSequence, "entrypoint/discovered", event.Seq)
			}
		case huntlog.ContextEnriched:
			var payload huntlog.ContextEnrichmentPayload
			if json.Unmarshal(event.Payload, &payload) == nil && payload.LeadID == result.LeadKey && currentResearchIntelTrajectoryProvenance(payload.Provenance, result.TargetBuild) {
				recordFirstTrajectoryStage(result.StageSequence, "context/enriched", event.Seq)
			}
		case huntlog.HypothesisGenerated:
			var payload huntlog.HypothesisPayload
			if json.Unmarshal(event.Payload, &payload) == nil && payload.LeadID == result.LeadKey && strings.TrimSpace(payload.HypothesisID) != "" && currentResearchIntelTrajectoryProvenance(payload.Provenance, result.TargetBuild) {
				hypothesisIDs[payload.HypothesisID] = true
				recordFirstTrajectoryStage(result.StageSequence, "hypothesis/generated", event.Seq)
			}
		case huntlog.HypothesisValidated:
			var payload huntlog.HypothesisValidationPayload
			if json.Unmarshal(event.Payload, &payload) != nil || !hypothesisIDs[payload.HypothesisID] || !independentValidatorRole(payload.ValidatorRole) || len(payload.EvidenceRefs) == 0 || !currentResearchIntelTrajectoryProvenance(payload.Provenance, result.TargetBuild) {
				continue
			}
			recordFirstTrajectoryStage(result.StageSequence, "hypothesis/validated", event.Seq)
			result.ValidatorRole = payload.ValidatorRole
			result.EvidenceRefs = append([]string(nil), payload.EvidenceRefs...)
		}
	}
	if !result.Admitted {
		result.Complete = true
		return result, nil
	}

	ordered := []string{
		"cue/queued",
		"threat_model/recorded",
		"entrypoint/discovered",
		"context/enriched",
		"hypothesis/generated",
		"hypothesis/validated",
	}
	var previous int64
	for _, stage := range ordered {
		seq := result.StageSequence[stage]
		if seq == 0 {
			result.Missing = append(result.Missing, stage)
			continue
		}
		if previous > 0 && seq <= previous {
			result.Missing = append(result.Missing, stage+":out-of-order")
		}
		previous = seq
	}
	result.Complete = len(result.Missing) == 0
	return result, nil
}

func currentResearchIntelTrajectoryProvenance(provenance huntlog.ReviewProvenance, targetBuild string) bool {
	return strings.TrimSpace(provenance.SourceRoot) != "" &&
		strings.TrimSpace(provenance.SourceRev) != "" &&
		researchIntelTrajectoryBuildAccepted(provenance.TargetBuild, targetBuild) &&
		strings.EqualFold(strings.TrimSpace(provenance.ProvenanceMode), "current")
}

// researchIntelTrajectoryHostBuild reports the live host build; overridable in tests.
var researchIntelTrajectoryHostBuild = appleCVEHostBuildVersion

// researchIntelTrajectoryBuildAccepted accepts review-lane provenance pinned to the
// cue's admitted build, or to the live host build when the host auto-updated after
// admission (a frozen admission build must not make coverage on the current build unsatisfiable).
func researchIntelTrajectoryBuildAccepted(provenanceBuild, admittedBuild string) bool {
	pb := strings.TrimSpace(provenanceBuild)
	if pb == "" {
		return false
	}
	if pb == strings.TrimSpace(admittedBuild) {
		return true
	}
	return pb == strings.TrimSpace(researchIntelTrajectoryHostBuild())
}

func recordFirstTrajectoryStage(stages map[string]int64, stage string, seq int64) {
	if stages[stage] == 0 {
		stages[stage] = seq
	}
}

func independentValidatorRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "", "maker", "researcher", "generator", "worker":
		return false
	default:
		return true
	}
}

func researchIntelTrajectoryTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "covered", "dead", "submitted":
		return true
	default:
		return false
	}
}

// researchIntelKilledFPSatisfiesDead lets a `dead` verdict stand without review-lane
// packets when the typed false-positive ledger holds a killed-fp row for the cue's lead
// that is anchored to the live host build and carries a real (non-unknown) disproof class.
// Only the dead status qualifies; covered/submitted still need the full trajectory.
func researchIntelKilledFPSatisfiesDead(status, leadKey string, rows []learning.FalsePositive, hostBuild string) bool {
	if strings.ToLower(strings.TrimSpace(status)) != "dead" || strings.TrimSpace(leadKey) == "" || strings.TrimSpace(hostBuild) == "" {
		return false
	}
	for _, row := range rows {
		class := strings.TrimSpace(row.DisproofClass)
		if row.Lead == leadKey && strings.TrimSpace(row.Provenance) == strings.TrimSpace(hostBuild) && class != "" && class != "unknown" {
			return true
		}
	}
	return false
}

func openEscalationKeys() map[string]bool {
	keys := map[string]bool{}
	for _, e := range learning.ListEscalations("open") {
		keys[e.LeadKey] = true
	}
	return keys
}

// researchIntelSupersededByOpenEscalations accepts a typed -superseded-by list only when it is non-empty and every named lead has an open escalation.
func researchIntelSupersededByOpenEscalations(list string, open map[string]bool) bool {
	n := 0
	for _, k := range strings.Split(list, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !open[k] {
			return false
		}
		n++
	}
	return n > 0
}

// researchIntelOmnibusUncoveredMembers returns the members of an omnibus cue
// component (" / "-separated) that have no coverage cell. A terminal or
// deferred verdict on an omnibus cue is only valid when every member has been
// covered; otherwise the unaudited members are dropped silently (the
// NetFSFramework miss). Single-component cues return nil.
func researchIntelOmnibusUncoveredMembers(component string, cellCount func(location string) int) []string {
	parts := strings.Split(component, " / ")
	if len(parts) < 2 {
		return nil
	}
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if cellCount(p) == 0 {
			out = append(out, p)
		}
	}
	return out
}

func researchIntelOmnibusGatedStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "covered", "dead", "deferred":
		return true
	}
	return false
}
