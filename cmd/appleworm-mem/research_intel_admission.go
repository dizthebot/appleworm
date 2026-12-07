package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

type researchIntelAdmissionOptions struct {
	MinimumPriority float64
	TargetBuild     string
	Limit           int
	DryRun          bool
	Now             time.Time
}

type researchIntelAdmissionUnit struct {
	CueID            string   `json:"cue_id"`
	LeadKey          string   `json:"lead_key"`
	Priority         float64  `json:"priority"`
	Component        string   `json:"component"`
	Boundary         string   `json:"boundary"`
	BugClass         string   `json:"bug_class"`
	Method           string   `json:"method"`
	SourceIDs        []string `json:"source_ids"`
	ExpectedArtifact string   `json:"expected_artifact"`
	Status           string   `json:"status"`
	ProgressMarker   string   `json:"progress_marker"`
	StopRule         string   `json:"stop_rule"`
}

type researchIntelAdmissionManifest struct {
	SchemaVersion        int                          `json:"schema_version"`
	PassID               string                       `json:"pass_id"`
	GeneratedAt          string                       `json:"generated_at"`
	SourceManifest       string                       `json:"source_manifest"`
	SourceManifestSHA256 string                       `json:"source_manifest_sha256"`
	TargetBuild          string                       `json:"target_build"`
	MinimumPriority      float64                      `json:"minimum_priority"`
	Complete             bool                         `json:"complete"`
	Units                []researchIntelAdmissionUnit `json:"units"`
}

type researchIntelAdmissionResult struct {
	PassID          string `json:"pass_id"`
	Eligible        int    `json:"eligible"`
	Queued          int    `json:"queued"`
	AlreadyAdmitted int    `json:"already_admitted"`
	ManifestPath    string `json:"manifest_path"`
	TargetBuild     string `json:"target_build"`
	DryRun          bool   `json:"dry_run"`
}

func admitResearchIntel(manifestPath, statePath, manifestOut string, manifest *intelligence.ResearchIntelManifest, state *intelligence.ResearchIntelState, opts researchIntelAdmissionOptions) (researchIntelAdmissionResult, error) {
	var result researchIntelAdmissionResult
	if manifest == nil || state == nil {
		return result, fmt.Errorf("manifest and state are required")
	}
	if opts.MinimumPriority <= 0 {
		return result, fmt.Errorf("minimum priority must be positive")
	}
	targetBuild, err := resolveResearchIntelTargetBuild(opts.TargetBuild)
	if err != nil {
		return result, err
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return result, fmt.Errorf("read source manifest: %w", err)
	}
	sourceSum := fmt.Sprintf("%x", sha256.Sum256(raw))
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	passID := fmt.Sprintf("research-intel-%s-%s", now.Format("20060102T150405Z"), sourceSum[:12])
	result = researchIntelAdmissionResult{
		PassID:       passID,
		ManifestPath: manifestOut,
		TargetBuild:  targetBuild,
		DryRun:       opts.DryRun,
	}
	hl, err := huntlog.Open(huntLogPath())
	if err != nil {
		return result, err
	}
	admittedFromLog, err := researchIntelAdmittedCueIDs(hl)
	if err != nil {
		return result, err
	}

	cues := append([]intelligence.ResearchIntelCue(nil), manifest.Cues...)
	sort.SliceStable(cues, func(i, j int) bool {
		if cues[i].Priority != cues[j].Priority {
			return cues[i].Priority > cues[j].Priority
		}
		return cues[i].ID < cues[j].ID
	})

	units := make([]researchIntelAdmissionUnit, 0)
	queuedIDs := make([]string, 0)
	for _, cue := range cues {
		if cue.Priority < opts.MinimumPriority {
			continue
		}
		status := cue.EffectiveStatus(state)
		unitStatus := status
		switch status {
		case "new", "needs-run", "researching", "deferred":
			result.Eligible++
			if status == "new" && admittedFromLog[cue.ID] != targetBuild && (opts.Limit <= 0 || len(queuedIDs) < opts.Limit) {
				unitStatus = "queued"
				queuedIDs = append(queuedIDs, cue.ID)
			} else {
				unitStatus = "already-admitted"
				result.AlreadyAdmitted++
			}
		}
		units = append(units, researchIntelAdmissionUnit{
			CueID:            cue.ID,
			LeadKey:          cue.LeadKey(),
			Priority:         cue.Priority,
			Component:        cue.Component,
			Boundary:         cue.Boundary,
			BugClass:         cue.BugClass,
			Method:           researchIntelMethod(cue),
			SourceIDs:        append([]string(nil), cue.SourceIDs...),
			ExpectedArtifact: cue.ArtifactRequirement,
			Status:           unitStatus,
			ProgressMarker:   "cue/queued:" + cue.ID,
			StopRule:         "hunt log contains cue/queued or cue/deferred for this cue on target build " + targetBuild,
		})
	}

	admissionManifest := researchIntelAdmissionManifest{
		SchemaVersion:        1,
		PassID:               passID,
		GeneratedAt:          now.Format(time.RFC3339),
		SourceManifest:       filepath.Clean(manifestPath),
		SourceManifestSHA256: sourceSum,
		TargetBuild:          targetBuild,
		MinimumPriority:      opts.MinimumPriority,
		Complete:             false,
		Units:                units,
	}
	if opts.DryRun {
		result.Queued = len(queuedIDs)
		return result, nil
	}

	if err := writeResearchIntelAdmissionManifest(manifestOut, admissionManifest); err != nil {
		return result, err
	}
	for _, cue := range cues {
		if cue.Priority < opts.MinimumPriority || cue.EffectiveStatus(state) != "new" || admittedFromLog[cue.ID] != targetBuild {
			continue
		}
		evidence := fmt.Sprintf("repaired_from_hunt_log;admission_manifest=%s;pass_id=%s;target_build=%s;source_manifest_sha256=%s", manifestOut, passID, targetBuild, sourceSum)
		if err := state.Mark(cue.ID, "needs-run", evidence); err != nil {
			return result, fmt.Errorf("repair admitted state for %s: %w", cue.ID, err)
		}
	}
	events := make([]huntlog.HuntEvent, 0, len(queuedIDs))
	for _, cueID := range queuedIDs {
		var unit researchIntelAdmissionUnit
		for _, candidate := range units {
			if candidate.CueID == cueID {
				unit = candidate
				break
			}
		}
		payload, err := json.Marshal(huntlog.CueAdmissionPayload{
			CueID:                unit.CueID,
			LeadKey:              unit.LeadKey,
			Priority:             unit.Priority,
			Component:            unit.Component,
			Boundary:             unit.Boundary,
			BugClass:             unit.BugClass,
			Method:               unit.Method,
			ExpectedArtifact:     unit.ExpectedArtifact,
			SourceIDs:            unit.SourceIDs,
			PassID:               passID,
			SourceManifestSHA256: sourceSum,
			TargetBuild:          targetBuild,
			ProgressMarker:       unit.ProgressMarker,
			StopRule:             unit.StopRule,
		})
		if err != nil {
			return result, err
		}
		events = append(events, huntlog.HuntEvent{Type: string(huntlog.CueQueued), Payload: payload})
		evidence := fmt.Sprintf("admission_manifest=%s;pass_id=%s;target_build=%s;source_manifest_sha256=%s", manifestOut, passID, targetBuild, sourceSum)
		if err := state.Mark(cueID, "needs-run", evidence); err != nil {
			return result, fmt.Errorf("mark %s needs-run: %w", cueID, err)
		}
		result.Queued++
	}
	if err := hl.AppendBatch(context.Background(), events); err != nil {
		return result, fmt.Errorf("append %d cue/queued events: %w", len(events), err)
	}
	if err := intelligence.SaveResearchIntelState(statePath, state); err != nil {
		return result, fmt.Errorf("save research intel state: %w", err)
	}
	admissionManifest.Complete = true
	if err := writeResearchIntelAdmissionManifest(manifestOut, admissionManifest); err != nil {
		return result, fmt.Errorf("finalize admission manifest: %w", err)
	}
	if err := hl.Project("review_manifest", filepath.Join(filepath.Dir(huntLogPath()), "review_manifest.json")); err != nil {
		return result, fmt.Errorf("project review manifest: %w", err)
	}
	return result, nil
}

func researchIntelAdmittedCueIDs(hl huntlog.Log) (map[string]string, error) {
	events, err := hl.ReadSince(0)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, event := range events {
		switch huntlog.EventType(event.Type) {
		case huntlog.CueQueued, huntlog.CueDeferred, huntlog.CueDead:
		default:
			continue
		}
		var payload struct {
			CueID       string `json:"cue_id"`
			Build       string `json:"build"`
			TargetBuild string `json:"target_build"`
		}
		if json.Unmarshal(event.Payload, &payload) == nil && strings.TrimSpace(payload.CueID) != "" {
			build := strings.TrimSpace(payload.TargetBuild)
			if build == "" {
				build = strings.TrimSpace(payload.Build)
			}
			out[strings.TrimSpace(payload.CueID)] = build
		}
	}
	return out, nil
}

func resolveResearchIntelTargetBuild(explicit string) (string, error) {
	if build := strings.TrimSpace(explicit); build != "" {
		return build, nil
	}
	if build := strings.TrimSpace(os.Getenv("APPLEWORM_TARGET_BUILD")); build != "" {
		return build, nil
	}
	out, err := exec.Command("/usr/bin/sw_vers", "-buildVersion").Output()
	if err != nil {
		return "", fmt.Errorf("resolve target build: pass -target-build or set APPLEWORM_TARGET_BUILD: %w", err)
	}
	build := strings.TrimSpace(string(out))
	if build == "" {
		return "", fmt.Errorf("resolve target build: sw_vers returned empty build")
	}
	return build, nil
}

func writeResearchIntelAdmissionManifest(path string, manifest researchIntelAdmissionManifest) error {
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp.")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
