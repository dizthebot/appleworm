package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestAdmissionWatchRecordsDeltaOnNewPeerSession(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(dir)

	artifact := filepath.Join(dir, "peer-evidence.txt")
	writeTestFile(t, artifact, "peer proof\n")
	record := filepath.Join(dir, "data", "intel", "peer-admission.txt")
	writeTestFile(t, record, strings.Join([]string{
		"peer-session-admission=1",
		"owned_peer=MagicKeyboard",
		"consumer_route=bluetoothd",
		"artifact=" + artifact,
		"ready=1",
		"",
	}, "\n"))

	stateDir := filepath.Join(dir, "watch")
	artifactDir := filepath.Join(dir, "watch", "artifacts")
	var buf strings.Builder
	if err := runAdmissionWatch(admissionWatchOptions{
		HostInventory: false,
		Roots:         []string{filepath.Join(dir, "data", "intel")},
		StateDir:      stateDir,
		ArtifactDir:   artifactDir,
		Now:           time.Now(),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "admission_watch_delta=named_owned_peer_session_count") {
		t.Fatalf("expected peer-session delta in output:\n%s", out)
	}

	records := learning.FeedbackRecords(0)
	var actions, observations int
	var action, observation *learning.FeedbackRecord
	for _, r := range records {
		if strings.TrimSpace(r.Lead) == "high-reward-recovery:owned-peer-session-admission" {
			if r.Kind == "action" {
				actions++
				copy := r
				action = &copy
			}
			if r.Kind == "observation" {
				observations++
				copy := r
				observation = &copy
			}
		}
	}
	if actions != 1 || observations != 1 {
		t.Fatalf("expected 1 action and 1 observation, got actions=%d observations=%d", actions, observations)
	}
	if action == nil || action.LoopKind != "proactive" || action.LoopTrigger != "resource-delta" {
		t.Fatalf("admission-watch action must record proactive resource-delta loop shape, got %+v", action)
	}
	if !strings.Contains(action.ProgressMarker, "named_owned_peer_session_count changed from 0 to 1") {
		t.Fatalf("admission-watch action progress marker does not name the metric delta: %q", action.ProgressMarker)
	}
	if observation == nil || observation.LoopKind != action.LoopKind || observation.LoopTrigger != action.LoopTrigger || observation.ProgressMarker != action.ProgressMarker {
		t.Fatalf("admission-watch observation must inherit action loop shape: action=%+v observation=%+v", action, observation)
	}
	if observation.MemoryWriteKind != learning.MemoryWriteCommand {
		t.Fatalf("admission-watch observation must carry a structured memory command, got %q", observation.MemoryWriteKind)
	}

	// A second run with the same state must not duplicate the observation.
	buf.Reset()
	if err := runAdmissionWatch(admissionWatchOptions{
		HostInventory: false,
		Roots:         []string{filepath.Join(dir, "data", "intel")},
		StateDir:      stateDir,
		ArtifactDir:   artifactDir,
		Now:           time.Now().Add(time.Minute),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "admission_watch_delta=") {
		t.Fatalf("second run should not trigger any delta:\n%s", buf.String())
	}
}

func TestAdmissionWatchRecordsDeltaOnBuildBump(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(dir)

	stateDir := filepath.Join(dir, "watch")
	artifactDir := filepath.Join(dir, "watch", "artifacts")

	// First run establishes the prior build.
	var buf strings.Builder
	if err := runAdmissionWatch(admissionWatchOptions{
		HostInventory: false,
		StateDir:      stateDir,
		ArtifactDir:   artifactDir,
		Now:           time.Now(),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "admission_watch_delta=build_delta") {
		t.Fatalf("first run should not report build delta without prior build:\n%s", buf.String())
	}

	// Pretend a prior build artifact exists so the next run sees a change.
	// The build-mediator scan reads prior build from high-reward-admission-* files in its artdir.
	writeTestFile(t, filepath.Join(stateDir, "high-reward-admission-old.txt"), "current_build=25F70\n")

	buf.Reset()
	if err := runAdmissionWatch(admissionWatchOptions{
		HostInventory: true,
		StateDir:      stateDir,
		ArtifactDir:   artifactDir,
		Now:           time.Now().Add(time.Minute),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "admission_watch_delta=build_delta") {
		t.Fatalf("expected build_delta delta after prior build change:\n%s", out)
	}

	records := learning.FeedbackRecords(0)
	var found bool
	for _, r := range records {
		if r.Kind == "observation" && strings.TrimSpace(r.Lead) == "high-reward-recovery:build-or-mediator-admission" && r.Outcome == "runnable" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected runnable build-or-mediator observation, got records=%+v", records)
	}
}

func TestAdmissionScanBuildMediatorOutputInsideArtDir(t *testing.T) {
	current, err := admissionCommandOutput(5*time.Second, "sw_vers", "-buildVersion")
	if err != nil || strings.TrimSpace(current) == "" {
		t.Skip("host build unavailable")
	}
	for _, tc := range []struct {
		name, prior, delta string
	}{
		{"changed", "prior-test-build", "1"},
		{"same", strings.TrimSpace(current), "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestFile(t, filepath.Join(dir, "high-reward-admission-prior.txt"), "current_build="+tc.prior+"\n")
			outPath := filepath.Join(dir, "high-reward-admission-current.txt")
			out, err := os.Create(outPath)
			if err != nil {
				t.Fatal(err)
			}
			admissionScanBuildMediator(out, nil, time.Now(), dir, true)
			if err := out.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(got), "prior_build="+tc.prior+"\n") || !strings.Contains(string(got), "build_delta="+tc.delta+"\n") {
				t.Fatalf("scan must compare against the prior artifact, not its own redirected output:\n%s", got)
			}
		})
	}
}

// TestAdmissionWatchSigningProfileDeltaIsFleetScoped pins that a recovered
// signing/producer capability is recorded as a structured resource_delta on the
// typed `signing-profile` subtype, which is what releases every lead parked on
// that subtype. Before the fix the observation was keyed by the metric name, a
// string no resource gate reads, so the parked leads never re-entered.
func TestAdmissionWatchSigningProfileDeltaIsFleetScoped(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(dir)

	prev := admissionAdhocProducerProbe
	t.Cleanup(func() { admissionAdhocProducerProbe = prev })
	admissionAdhocProducerProbe = func() (bool, string) { return true, "capable" }
	prevLaunch := admissionAdhocProducerLaunchProbe
	t.Cleanup(func() { admissionAdhocProducerLaunchProbe = prevLaunch })
	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		return adhocProducerLaunchResult{Launched: true, Verdict: adhocLaunchLaunched, Detail: "stub launch"}
	}

	stateDir := filepath.Join(dir, "watch")
	artifactDir := filepath.Join(dir, "watch", "artifacts")
	var buf strings.Builder
	if err := runAdmissionWatch(admissionWatchOptions{
		HostInventory: true,
		Roots:         []string{filepath.Join(dir, "data", "intel")},
		StateDir:      stateDir,
		ArtifactDir:   artifactDir,
		Now:           time.Now(),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "admission_watch_delta=adhoc_app_sandbox_producer") {
		t.Fatalf("expected ad-hoc producer capability delta:\n%s", buf.String())
	}

	var signing *learning.FeedbackRecord
	for i, r := range learning.FeedbackRecords(0) {
		if r.Kind == "observation" && strings.Contains(r.OracleResult, "adhoc_app_sandbox_producer=1") {
			signing = &learning.FeedbackRecords(0)[i]
			break
		}
	}
	if signing == nil {
		t.Fatalf("no observation recorded for the ad-hoc producer capability delta")
	}
	if signing.FailureSubtype != "signing-profile" {
		t.Fatalf("delta must be keyed by the typed resource subtype, got %q", signing.FailureSubtype)
	}
	if !signing.ResourceDelta {
		t.Fatalf("signing-profile recovery must be a structured resource_delta so parked leads are released")
	}
	if !resourceAbsenceSubtype(signing.FailureSubtype) {
		t.Fatalf("recorded subtype %q is not a typed resource-absence subtype", signing.FailureSubtype)
	}

	// Opposite edge: a metric with no typed resource subtype keeps the historical
	// lead-scoped, metric-keyed observation and must NOT claim a fleet resource
	// delta it did not prove.
	learning.SetDataRoot(t.TempDir())
	if err := recordAdmissionWatchDelta("high-reward-recovery:victim-candidate-admission", "reachability-harness-generator",
		"named_qualified_candidate_count", "", 2, 1, filepath.Join(dir, "artifact.txt"), time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, r := range learning.FeedbackRecords(0) {
		if r.Kind != "observation" {
			continue
		}
		if r.FailureSubtype != "named_qualified_candidate_count" {
			t.Fatalf("untyped metric must stay metric-keyed, got %q", r.FailureSubtype)
		}
		if r.ResourceDelta {
			t.Fatalf("untyped metric must not emit a fleet resource_delta")
		}
	}
}
