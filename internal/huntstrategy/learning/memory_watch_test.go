package learning

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func recordMemoryWatchAction(t *testing.T, id, lead string) {
	t.Helper()
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:               id,
		Kind:             "action",
		Lead:             lead,
		ActionType:       "verify",
		CheapFilter:      "memory-watch fixture",
		Oracle:           "memory-watch fixture",
		ExpectedArtifact: "fixture observation",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryWatchQuietLedger(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordMemoryWatchAction(t, "a1", "lead-a")
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:               "a1",
		Kind:             "observation",
		Lead:             "lead-a",
		Outcome:          "parsed",
		OracleResult:     "first distinct observation",
		FailureClass:     "none",
		NextAction:       "extend",
		MemoryWrite:      "appleworm-mem observe -lead lead-a -outcome parsed",
		ExpectedArtifact: "log",
	}); err != nil {
		t.Fatal(err)
	}
	recordMemoryWatchAction(t, "a2", "lead-b")
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             "a2",
		Kind:           "observation",
		Lead:           "lead-b",
		Outcome:        "wall",
		OracleResult:   "second distinct observation",
		Artifact:       "work/leads/lead-b/evidence/wall.txt",
		FailureClass:   "reachability-wall",
		FailureSubtype: "dead-code",
		NextAction:     "pivot",
		MemoryWrite:    "appleworm-mem observe -lead lead-b -outcome rejected",
	}); err != nil {
		t.Fatal(err)
	}
	st := MemoryWatch(50)
	if !st.OK() {
		t.Fatalf("quiet ledger should be OK: %+v %s", st, st.Detail())
	}
}

func TestMemoryWatchFlagsDuplicateFindingSig(t *testing.T) {
	SetDataRoot(t.TempDir())
	if err := os.MkdirAll(dataPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	rows := []Finding{
		{Unix: 1, Surface: "s", Strategy: "x", Kind: "leak", Sig: "leak|s|x"},
		{Unix: 2, Surface: "s", Strategy: "x", Kind: "leak", Sig: "leak|s|x"},
	}
	f, err := os.Create(filepath.Join(root(), "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		b, _ := json.Marshal(r)
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	st := MemoryWatch(50)
	if st.DuplicateFindingSigs != 1 || st.OK() {
		t.Fatalf("duplicate finding sig not detected: %+v", st)
	}
}

func TestMemoryWatchFlagsRepeatedFeedbackPayload(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordMemoryWatchAction(t, "obs-repeat", "lead-repeat")
	for i := 0; i < memoryWatchFeedbackRepeatThreshold; i++ {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:           "obs-repeat",
			Kind:         "observation",
			Lead:         "lead-repeat",
			Outcome:      "parsed",
			OracleResult: "same exact blocked state with no new evidence",
			FailureClass: "transient-infra",
			NextAction:   "retry-later",
			MemoryWrite:  "appleworm-mem observe -lead lead-repeat -outcome parsed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	st := MemoryWatch(50)
	if st.RepeatedFeedbackPayloads != 1 || st.MaxFeedbackPayloadRepeat != memoryWatchFeedbackRepeatThreshold || st.OK() {
		t.Fatalf("repeated payload not detected: %+v", st)
	}
}

func TestMemoryWatchResolutionKeyRetiresOnlyOlderRepeatedPayload(t *testing.T) {
	SetDataRoot(t.TempDir())
	repeated := FeedbackRecord{
		ID:           "obs-repeat",
		Kind:         "observation",
		Lead:         "lead-repeat",
		Outcome:      "parsed",
		OracleResult: "same exact blocked state with no new evidence",
		FailureClass: "none",
		NextAction:   "extend",
		MemoryWrite:  "appleworm-mem observe -lead lead-repeat -outcome parsed",
	}
	resolutionKey := memoryWatchPayloadResolutionKey(feedbackPayloadKey(repeated))

	recordMemoryWatchAction(t, "obs-repeat", "lead-repeat")
	for i := 0; i < memoryWatchFeedbackRepeatThreshold; i++ {
		row := repeated
		row.Unix = int64(100 + i)
		if _, err := recordFeedbackForTest(t, row); err != nil {
			t.Fatal(err)
		}
	}
	if st := MemoryWatch(0); st.RepeatedFeedbackPayloads != 1 || st.OK() {
		t.Fatalf("setup failed, repeated payload should be hot: %+v %s", st, st.Detail())
	}

	recordMemoryWatchAction(t, "memory-watch-resolution", "appleworm-issue:memory-anomaly-watch")
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Unix:          1000,
		ID:            "memory-watch-resolution",
		Kind:          "observation",
		Lead:          "appleworm-issue:memory-anomaly-watch",
		Outcome:       "parsed",
		OracleResult:  "source fix routes lead-repeat away from the repeated executor path",
		FailureClass:  "none",
		NextAction:    "extend",
		MemoryWrite:   "appleworm-mem intervene -tier loop -scope memory-watch -change 'resolved repeated payload producer'",
		ResolutionKey: resolutionKey,
		ResolvedBy:    "focused regression plus doctor memory-watch verifier",
	}); err != nil {
		t.Fatal(err)
	}
	if st := MemoryWatch(0); st.RepeatedFeedbackPayloads != 0 || !st.OK() {
		t.Fatalf("resolved payload rows should be retired: %+v %s", st, st.Detail())
	}

	for i := 0; i < memoryWatchFeedbackRepeatThreshold; i++ {
		row := repeated
		row.Unix = int64(1100 + i)
		if _, err := recordFeedbackForTest(t, row); err != nil {
			t.Fatal(err)
		}
	}
	if st := MemoryWatch(0); st.RepeatedFeedbackPayloads != 1 || st.OK() {
		t.Fatalf("newer repeated payload must still alert: %+v %s", st, st.Detail())
	}
}

func TestMemoryWatchCoolsHistoricalLeadBurst(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordMemoryWatchAction(t, "old-hot", "old-hot-lead")
	for i := 0; i < 3; i++ {
		lead := fmt.Sprintf("fresh-lead-%d", i)
		recordMemoryWatchAction(t, lead, lead)
	}
	for i := 0; i < memoryWatchLeadBurstThreshold+5; i++ {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:               "old-hot",
			Kind:             "observation",
			Lead:             "old-hot-lead",
			Outcome:          "invalid",
			OracleResult:     fmt.Sprintf("old managed-host blocker %d", i),
			FailureClass:     "transient-infra",
			NextAction:       fmt.Sprintf("retry-later-%d", i),
			MemoryWrite:      "old hot lead observation",
			Artifact:         "NONE",
			ActionType:       "verify",
			ExpectedArtifact: "old artifact",
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < memoryWatchRecentWindow; i++ {
		lead := fmt.Sprintf("fresh-lead-%d", i%3)
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:               lead,
			Kind:             "observation",
			Lead:             lead,
			Outcome:          "parsed",
			OracleResult:     fmt.Sprintf("fresh variant work %d", i),
			FailureClass:     "none",
			NextAction:       fmt.Sprintf("extend-%d", i),
			MemoryWrite:      "fresh observation",
			Artifact:         "work/fresh.log",
			ActionType:       "diff",
			ExpectedArtifact: "fresh artifact",
		}); err != nil {
			t.Fatal(err)
		}
	}
	st := MemoryWatch(0)
	if st.MaxFeedbackLeadBurst < memoryWatchLeadBurstThreshold {
		t.Fatalf("setup failed, expected historical burst: %+v", st)
	}
	if st.RecentMaxFeedbackLeadBurst >= memoryWatchRecentLeadThreshold {
		t.Fatalf("setup failed, recent window still hot: %+v", st)
	}
	if !st.OK() {
		t.Fatalf("historical burst should cool once recent window diversifies: %+v %s", st, st.Detail())
	}
}

func TestMemoryWatchKeepsRecentLeadBurstHot(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordMemoryWatchAction(t, "old-hot-lead", "old-hot-lead")
	recordMemoryWatchAction(t, "recent-hot-lead", "recent-hot-lead")
	for i := 0; i < memoryWatchLeadBurstThreshold+5; i++ {
		lead := "old-hot-lead"
		if i >= memoryWatchLeadBurstThreshold-10 {
			lead = "recent-hot-lead"
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:               lead,
			Kind:             "observation",
			Lead:             lead,
			Outcome:          "invalid",
			OracleResult:     "same current blocker",
			FailureClass:     "transient-infra",
			NextAction:       "retry-later",
			MemoryWrite:      "hot lead observation",
			Artifact:         "NONE",
			ActionType:       "verify",
			ExpectedArtifact: "hot artifact",
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < memoryWatchRecentLeadThreshold; i++ {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:               "recent-hot-lead",
			Kind:             "observation",
			Lead:             "recent-hot-lead",
			Outcome:          "invalid",
			OracleResult:     "new same current blocker",
			FailureClass:     "transient-infra",
			NextAction:       "retry-later",
			MemoryWrite:      "recent hot lead observation",
			Artifact:         "NONE",
			ActionType:       "verify",
			ExpectedArtifact: "hot artifact",
		}); err != nil {
			t.Fatal(err)
		}
	}
	st := MemoryWatch(0)
	if st.RecentMaxFeedbackLeadBurst < memoryWatchRecentLeadThreshold || st.OK() {
		t.Fatalf("recent burst should remain hot: %+v %s", st, st.Detail())
	}
}

func TestMemoryWatchSeparatesStructuredIssuesByResolutionKey(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < memoryWatchLeadBurstThreshold+5; i++ {
		id := fmt.Sprintf("pipeline-issue-%d", i)
		resolutionKey := fmt.Sprintf("pipeline:distinct-alert-%d", i)
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:            id,
			Kind:          "action",
			Lead:          "appleworm-issue:pipeline-pipeline_alert",
			ActionType:    "meta-evolve",
			CheapFilter:   "structured issue fixture",
			Oracle:        "pipeline",
			ResolutionKey: resolutionKey,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:            id,
			Kind:          "observation",
			Lead:          "appleworm-issue:pipeline-pipeline_alert",
			Outcome:       "parsed",
			OracleResult:  fmt.Sprintf("distinct pipeline alert %d", i),
			FailureClass:  "pipeline-alert",
			NextAction:    "modify",
			MemoryWrite:   "structured issue fed into feedback",
			ResolutionKey: resolutionKey,
		}); err != nil {
			t.Fatal(err)
		}
	}

	st := MemoryWatch(0)
	if !st.OK() || st.MaxFeedbackLeadBurst != 1 || st.RecentMaxFeedbackLeadBurst != 1 {
		t.Fatalf("distinct structured issues should not form one hot lead: %+v %s", st, st.Detail())
	}
}

func TestMemoryWatchKeepsRepeatedStructuredIssueHot(t *testing.T) {
	SetDataRoot(t.TempDir())
	resolutionKey := "pipeline:same-alert"
	for i := 0; i < memoryWatchLeadBurstThreshold+5; i++ {
		id := fmt.Sprintf("same-pipeline-issue-%d", i)
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:            id,
			Kind:          "action",
			Lead:          "appleworm-issue:pipeline-pipeline_alert",
			ActionType:    "meta-evolve",
			CheapFilter:   "structured issue fixture",
			Oracle:        "pipeline",
			ResolutionKey: resolutionKey,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:            id,
			Kind:          "observation",
			Lead:          "appleworm-issue:pipeline-pipeline_alert",
			Outcome:       "parsed",
			OracleResult:  fmt.Sprintf("same pipeline alert occurrence %d", i),
			FailureClass:  "pipeline-alert",
			NextAction:    "modify",
			MemoryWrite:   "structured issue fed into feedback",
			ResolutionKey: resolutionKey,
		}); err != nil {
			t.Fatal(err)
		}
	}

	st := MemoryWatch(0)
	if st.OK() || st.MaxFeedbackLeadBurst < memoryWatchLeadBurstThreshold || st.RecentMaxFeedbackLeadBurst < memoryWatchRecentLeadThreshold {
		t.Fatalf("repeated structured issue should remain hot: %+v %s", st, st.Detail())
	}
}
