package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

const admissionWatchStateDir = "work/leads/high-reward-recovery_admission-delta-required/watch"

type admissionWatchOptions struct {
	HostInventory bool
	Now           time.Time
	StateDir      string
	ArtifactDir   string
	Roots         []string
	Out           io.Writer
}

type admissionWatchSnapshot struct {
	Unix         int64          `json:"unix"`
	Values       map[string]int `json:"values"`
	ArtifactHash string         `json:"artifact_hash,omitempty"`
}

type admissionWatchMetric struct {
	Key      string
	Category highRewardAdmissionDeltaCategory
	Skill    string
	// ResourceSubtype is the typed resourceAbsenceSubtype this metric recovers.
	// When set, a positive delta is recorded as a fleet-scoped resource_delta so
	// every lead parked on that subtype is released; leaving it empty keeps the
	// historical lead-scoped, metric-keyed observation.
	ResourceSubtype string
}

var admissionWatchMetrics = []admissionWatchMetric{
	{Key: "named_owned_peer_session_count", Category: highRewardAdmissionPeerSession, Skill: "wireless-proximity-chain"},
	{Key: "valid_signing_identity_count", Category: highRewardAdmissionSigningProfile, Skill: "feedback-loop-optimizer", ResourceSubtype: "signing-profile"},
	{Key: "adhoc_app_sandbox_producer", Category: highRewardAdmissionSigningProfile, Skill: "feedback-loop-optimizer", ResourceSubtype: "signing-profile"},
	// Executed-producer capability. Deliberately lead-scoped (no ResourceSubtype):
	// the subtypes a failed producer launch gets parked under (consumer-absent,
	// session-absent) are shared with unrelated victim/peer classes, so a
	// fleet-wide resource_delta keyed on them would unpark rows this measurement
	// says nothing about.
	{Key: "adhoc_app_sandbox_producer_launch", Category: highRewardAdmissionSigningProfile, Skill: "reachability-harness-generator"},
	{Key: "named_qualified_candidate_count", Category: highRewardAdmissionVictimCandidate, Skill: "reachability-harness-generator"},
	{Key: "named_new_mediator_count", Category: highRewardAdmissionBuildOrMediator, Skill: "privileged-sink-gap"},
}

func cmdAdmissionWatch(args []string) {
	if err := runAdmissionWatch(admissionWatchOptions{
		HostInventory: true,
		Out:           os.Stdout,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runAdmissionWatch(opts admissionWatchOptions) error {
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = admissionWatchStateDir
	}
	artifactDir := opts.ArtifactDir
	if artifactDir == "" {
		artifactDir = stateDir
	}
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return fmt.Errorf("admission-watch: mkdir artifact dir: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("admission-watch: mkdir state dir: %w", err)
	}

	roots := opts.Roots
	if len(roots) == 0 {
		roots = []string{"data/intel", "work/leads"}
	}

	idPrefix := now.UTC().Format("20060102T150405Z")
	artifactPath := filepath.Join(artifactDir, fmt.Sprintf("admission-watch-%s.txt", idPrefix))

	artifactBuf := &bytes.Buffer{}
	fmt.Fprintf(artifactBuf, "admission_watch_unix=%d\n", now.Unix())
	fmt.Fprintf(artifactBuf, "admission_watch_id=%s\n", idPrefix)

	// The build-mediator scan looks for prior high-reward-admission artifacts in its
	// artdir. Keep them in the same state directory as the snapshot so build deltas
	// persist across runs.
	buildMediatorArtDir := stateDir
	_ = os.MkdirAll(buildMediatorArtDir, 0o755)

	for _, kind := range []string{"peer-session", "signing-profile", "victim-candidate", "build-mediator"} {
		buf := &bytes.Buffer{}
		scanOpts := admissionScanOptions{
			Kind:          kind,
			ArtDir:        buildMediatorArtDir,
			HostInventory: opts.HostInventory,
			Roots:         roots,
			Now:           now,
			Out:           buf,
		}
		if err := runAdmissionScan(scanOpts); err != nil {
			fmt.Fprintf(artifactBuf, "admission_scan_kind=%s_error=%s\n", kind, strings.ReplaceAll(err.Error(), "\n", " "))
		} else {
			fmt.Fprint(artifactBuf, buf.String())
		}
	}

	artifactBytes := artifactBuf.Bytes()
	artifactHash := fmt.Sprintf("%x", sha256.Sum256(artifactBytes))

	current := admissionWatchSnapshot{
		Unix:         now.Unix(),
		Values:       extractAdmissionWatchMetrics(string(artifactBytes)),
		ArtifactHash: artifactHash,
	}

	lastPath := filepath.Join(stateDir, "last.json")
	last, _ := loadAdmissionWatchSnapshot(lastPath)

	triggered := 0
	for _, metric := range admissionWatchMetrics {
		curVal := current.Values[metric.Key]
		lastVal := last.Values[metric.Key]
		if curVal > lastVal {
			lead := "high-reward-recovery:" + string(metric.Category) + "-admission"
			if err := recordAdmissionWatchDelta(lead, metric.Skill, metric.Key, metric.ResourceSubtype, curVal, lastVal, artifactPath, now); err != nil {
				fmt.Fprintf(artifactBuf, "admission_watch_feedback_error=%s\n", strings.ReplaceAll(err.Error(), "\n", " "))
			} else {
				triggered++
				fmt.Fprintf(artifactBuf, "admission_watch_delta=%s old=%d new=%d lead=%s\n", metric.Key, lastVal, curVal, lead)
			}
		}
	}
	// build_delta is a boolean; treat it under the same build-or-mediator category.
	buildDelta := current.Values["build_delta"]
	lastBuildDelta := last.Values["build_delta"]
	if buildDelta > lastBuildDelta {
		lead := "high-reward-recovery:" + string(highRewardAdmissionBuildOrMediator) + "-admission"
		if err := recordAdmissionWatchDelta(lead, "privileged-sink-gap", "build_delta", "", buildDelta, lastBuildDelta, artifactPath, now); err != nil {
			fmt.Fprintf(artifactBuf, "admission_watch_feedback_error=%s\n", strings.ReplaceAll(err.Error(), "\n", " "))
		} else {
			triggered++
			fmt.Fprintf(artifactBuf, "admission_watch_delta=build_delta old=%d new=%d lead=%s\n", lastBuildDelta, buildDelta, lead)
		}
	}

	if err := os.WriteFile(artifactPath, artifactBuf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("admission-watch: write artifact: %w", err)
	}

	if err := saveAdmissionWatchSnapshot(lastPath, current); err != nil {
		return fmt.Errorf("admission-watch: save snapshot: %w", err)
	}

	fmt.Fprint(out, artifactBuf.String())
	fmt.Fprintf(out, "admission_watch_complete id=%s metrics=%d triggered=%d artifact=%s\n",
		idPrefix, len(current.Values), triggered, artifactPath)
	return nil
}

// admissionWatchMetricKeys derives the extracted key set from the metric table
// so a newly tracked capability cannot be silently dropped by a stale duplicate
// list. build_delta has no admissionWatchMetric row and is appended explicitly.
func admissionWatchMetricKeys() []string {
	keys := make([]string, 0, len(admissionWatchMetrics)+1)
	for _, metric := range admissionWatchMetrics {
		keys = append(keys, metric.Key)
	}
	return append(keys, "build_delta")
}

func extractAdmissionWatchMetrics(text string) map[string]int {
	values := map[string]int{}
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		for _, key := range admissionWatchMetricKeys() {
			prefix := key + "="
			if strings.HasPrefix(line, prefix) {
				v, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
				values[key] = v
			}
		}
	}
	return values
}

func loadAdmissionWatchSnapshot(path string) (admissionWatchSnapshot, error) {
	var snap admissionWatchSnapshot
	raw, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return snap, err
	}
	if snap.Values == nil {
		snap.Values = map[string]int{}
	}
	return snap, nil
}

func saveAdmissionWatchSnapshot(path string, snap admissionWatchSnapshot) error {
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

func recordAdmissionWatchDelta(lead, skill, metricKey, resourceSubtype string, newVal, oldVal int, artifact string, now time.Time) error {
	id := fmt.Sprintf("admission-watch-%s-%s", metricKey, now.UTC().Format("20060102T150405Z"))
	target := fmt.Sprintf("high-reward admission delta: %s", metricKey)
	input := fmt.Sprintf("%s changed from %d to %d", metricKey, oldVal, newVal)
	oracle := "pre-target admission inventory detects a fresh delta for a blocked high-reward row"
	expectedArtifact := "admission-watch scan log with typed positive metric and existing evidence record"
	stopRule := "paired resource_delta observation records the changed metric and artifact, otherwise the blocked row stays parked"
	progressMarker := fmt.Sprintf("%s changed from %d to %d", metricKey, oldVal, newVal)
	if _, err := learning.RecordFeedback(learning.FeedbackRecord{
		ID:               id,
		Kind:             "action",
		Lead:             lead,
		ActionType:       "meta-evolve",
		Target:           target,
		Input:            input,
		CheapFilter:      "pre-target inventory only; no Apple service trigger",
		Oracle:           oracle,
		ExpectedArtifact: expectedArtifact,
		StopRule:         stopRule,
		LoopKind:         "proactive",
		LoopTrigger:      "resource-delta",
		ProgressMarker:   progressMarker,
	}); err != nil {
		return fmt.Errorf("record action: %w", err)
	}
	// A metric that names a typed resource subtype recovers a FLEET fact, so it
	// is recorded as a structured resource_delta on that subtype. Without it the
	// observation is keyed by the metric name, which no resource gate reads, and
	// leads parked on the subtype stay parked after the resource returns.
	observationSubtype := metricKey
	resourceDelta := false
	if subtype := strings.TrimSpace(resourceSubtype); subtype != "" {
		observationSubtype = subtype
		resourceDelta = true
	}
	_, err := learning.RecordFeedback(learning.FeedbackRecord{
		ID:             id,
		Kind:           "observation",
		Lead:           lead,
		Outcome:        "runnable",
		OracleResult:   fmt.Sprintf("%s=%d (was %d)", metricKey, newVal, oldVal),
		Artifact:       artifact,
		FailureClass:   "none",
		FailureSubtype: observationSubtype,
		ResourceDelta:  resourceDelta,
		NextAction:     "extend",
		MemoryWrite: fmt.Sprintf("appleworm-mem intervene -tier loop -scope admission-watch -change %q",
			fmt.Sprintf("admission delta for %s is now present; yield-plan next may retry related high-reward rows", lead)),
	})
	return err
}

// researchIntelPreconditionReady checks whether a public-intel bounty row has a
// concrete runtime precondition before it is allowed to compete as a live hunt
// lead. Preconditions are: a related Apple CVE with local diff cache, a
// promoted artifact in the feedback corpus, or a staged component build-diff
// artifact in the lead workspace.
func researchIntelPreconditionReady(row bountyRankRow, cue intelligence.ResearchIntelCue, opts yieldNextOptions) (bool, string) {
	if row.MaxRewardUSD < 1000000 {
		return true, "reward below $1M gate"
	}
	if researchIntelPreconditionArtifactReady(row, opts) {
		return true, "promoted artifact in feedback corpus"
	}
	if pccProvisioningCueNeedsAssetPreflight(cue) && pccVREAssetPreflightReady(pccVREAssetRoot()) {
		return true, "PCC VRE affected/fixed asset cache ready"
	}
	if researchIntelPreconditionAppleCVEReady(row, cue) {
		return true, "Apple CVE diff cache or triage ready"
	}
	if researchIntelPreconditionBuildDiffReady(row, cue) {
		return true, "component build-diff artifact in lead workspace"
	}
	return false, "no CVE diff cache, promoted artifact, or component build-diff"
}

func researchIntelPreconditionArtifactReady(row bountyRankRow, opts yieldNextOptions) bool {
	leadKey := strings.ToLower(strings.TrimSpace(row.LeadKey))
	if leadKey == "" {
		return false
	}
	positiveOutcomes := map[string]bool{
		"runnable": true,
		"flagged":  true,
		"leaked":   true,
		"parsed":   true,
		"promoted": true,
	}
	check := func(records []learning.FeedbackRecord) bool {
		for i := len(records) - 1; i >= 0; i-- {
			r := records[i]
			if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
				continue
			}
			if strings.ToLower(strings.TrimSpace(r.Lead)) != leadKey {
				continue
			}
			if !positiveOutcomes[strings.ToLower(strings.TrimSpace(r.Outcome))] {
				continue
			}
			if strings.ToLower(strings.TrimSpace(r.FailureClass)) != "none" {
				continue
			}
			if strings.TrimSpace(r.Artifact) == "" || strings.EqualFold(strings.TrimSpace(r.Artifact), "none") {
				continue
			}
			return true
		}
		return false
	}
	usedProvided := false
	for _, records := range [][]learning.FeedbackRecord{opts.feedback, opts.bountyFeedback} {
		if records == nil {
			continue
		}
		usedProvided = true
		if check(records) {
			return true
		}
	}
	if usedProvided {
		return false
	}
	if check(feedbackRecordsForYieldNext(0)) {
		return true
	}
	return false
}

func researchIntelPreconditionAppleCVEReady(row bountyRankRow, cue intelligence.ResearchIntelCue) bool {
	store, err := intelligence.NewAppleCVEStore(intelDBPath())
	if err != nil {
		return false
	}
	defer store.Close()

	componentTokens := researchIntelComponentTokens(row.Component, cue.Component)
	if len(componentTokens) == 0 {
		return false
	}
	ctx := context.Background()
	for _, status := range []string{"needs-diff", "diffed", "unmapped", "deferred"} {
		rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "macOS", Status: status, Limit: 512})
		if err != nil {
			continue
		}
		for _, cveRow := range rows {
			if !appleCVERowMatchesComponent(cveRow, componentTokens) {
				continue
			}
			if appleCVEVariantDiffCacheReady(cveRow) || appleCVEVariantTriageReady(cveRow) {
				return true
			}
		}
	}
	return false
}

func researchIntelComponentTokens(rowComponent, cueComponent string) []string {
	tokens := map[string]bool{}
	for _, s := range []string{rowComponent, cueComponent} {
		for _, tok := range strings.FieldsFunc(strings.ToLower(strings.TrimSpace(s)), func(r rune) bool {
			return r == '/' || r == ' ' || r == '_' || r == '-' || r == '.' || r == ',' || r == '&'
		}) {
			tok = strings.TrimSpace(tok)
			if len(tok) >= 2 {
				tokens[tok] = true
			}
		}
	}
	out := make([]string, 0, len(tokens))
	for t := range tokens {
		out = append(out, t)
	}
	return out
}

func appleCVERowMatchesComponent(row intelligence.AppleCVEMatrixRow, tokens []string) bool {
	text := strings.ToLower(strings.TrimSpace(row.Component))
	if text == "" {
		return false
	}
	for _, tok := range tokens {
		if strings.Contains(text, tok) {
			return true
		}
	}
	return false
}

func researchIntelPreconditionBuildDiffReady(row bountyRankRow, cue intelligence.ResearchIntelCue) bool {
	leadKey := strings.ToLower(strings.TrimSpace(row.LeadKey))
	if leadKey != "" {
		// Accept the canonical workspace path or the yield-prefixed sibling that the
		// runner uses for queued leads. A complete, non-empty lead record in the
		// lead's own component-diff artifact is treated as a runtime precondition;
		// the artifact is already scoped to this lead by the variant-diff pipeline.
		evidenceDirs := []string{
			filepath.Join("work", "leads", leadKey, "evidence"),
			filepath.Join("work", "leads", "yield_"+leadKey, "evidence"),
		}
		for _, evidenceDir := range evidenceDirs {
			matches, err := filepath.Glob(filepath.Join(evidenceDir, "component-diff-*.json"))
			if err != nil || len(matches) == 0 {
				continue
			}
			for _, path := range matches {
				b, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				var leads []variantdiff.Lead
				if err := json.Unmarshal(b, &leads); err != nil {
					continue
				}
				for _, lead := range leads {
					if buildDiffLeadSatisfiesPrecondition(lead) {
						return true
					}
				}
			}
		}
	}
	// Fallback: the variant-diff pipeline produces cross-version leads under
	// work/variant-diff-*. If any lead matches this research-intel component, the
	// cue has concrete build-diff evidence and should not stay gated behind the
	// $1M precondition wall.
	return researchIntelVariantDiffCacheReady(row, cue)
}

var researchIntelVariantDiffLoadCache = struct {
	mu    sync.Mutex
	key   string
	leads []variantdiff.Lead
}{}

func loadResearchIntelVariantDiffLeads() []variantdiff.Lead {
	roots := appleCVEVariantDiffWorkDirs()
	var paths []string
	var mtimeSum int64
	for _, root := range roots {
		matches, err := filepath.Glob(filepath.Join(root, "leads", "*.json"))
		if err != nil {
			continue
		}
		for _, p := range matches {
			paths = append(paths, p)
			if fi, err := os.Stat(p); err == nil {
				mtimeSum += fi.ModTime().Unix()
			}
		}
	}
	sort.Strings(paths)
	key := strings.Join(paths, "\x00") + "\x00" + strconv.FormatInt(mtimeSum, 10)

	researchIntelVariantDiffLoadCache.mu.Lock()
	defer researchIntelVariantDiffLoadCache.mu.Unlock()
	if researchIntelVariantDiffLoadCache.key == key {
		return researchIntelVariantDiffLoadCache.leads
	}

	var all []variantdiff.Lead
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var leads []variantdiff.Lead
		if err := json.Unmarshal(b, &leads); err != nil {
			continue
		}
		all = append(all, leads...)
	}
	researchIntelVariantDiffLoadCache.key = key
	researchIntelVariantDiffLoadCache.leads = all
	return all
}

func researchIntelVariantDiffCacheReady(row bountyRankRow, cue intelligence.ResearchIntelCue) bool {
	tokens := researchIntelComponentTokens(row.Component, cue.Component)
	if len(tokens) == 0 {
		return false
	}
	for _, lead := range loadResearchIntelVariantDiffLeads() {
		if !buildDiffLeadSatisfiesPrecondition(lead) {
			continue
		}
		text := strings.ToLower(strings.Join([]string{
			lead.TargetBinary,
			lead.TargetFunction,
			lead.ChangedFunction,
			lead.SiblingFunction,
			strings.Join(lead.Tags, " "),
			lead.Hypothesis,
		}, " "))
		for _, tok := range tokens {
			if strings.Contains(text, tok) {
				return true
			}
		}
	}
	return false
}

func buildDiffLeadSatisfiesPrecondition(lead variantdiff.Lead) bool {
	if strings.TrimSpace(lead.Source) == "" ||
		strings.TrimSpace(lead.LeadType) == "" ||
		strings.TrimSpace(lead.TargetBinary) == "" ||
		strings.TrimSpace(lead.TargetFunction) == "" ||
		strings.TrimSpace(lead.OldVersion) == "" ||
		strings.TrimSpace(lead.NewVersion) == "" ||
		strings.TrimSpace(lead.Hypothesis) == "" ||
		strings.TrimSpace(lead.Evidence) == "" ||
		lead.Confidence <= 0 || lead.Rank <= 0 {
		return false
	}
	return true
}
