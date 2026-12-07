package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIngestLogFeedbackRecordsTypedPairs(t *testing.T) {
	SetDataRoot(t.TempDir())
	logPath := filepath.Join(t.TempDir(), "hunt.log")
	body := strings.Join([]string{
		"normal progress line",
		"local 25F80 WebKit diff failed because old dyld_shared_cache_arm64e.01 is absent",
		"verify-gate control WKWebView exited 134: WEBCONTENT_TERMINATED pid=0 sawJS=false",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	records, err := IngestLogFeedback(LogFeedbackIngestOptions{Paths: []string{logPath}, MaxLines: 20})
	if err != nil {
		t.Fatalf("IngestLogFeedback: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("records=%d, want two action/observation pairs: %+v", len(records), records)
	}
	stats := FeedbackStatsFor(20)
	if stats.Actions != 2 || stats.Observations != 2 || stats.UnpairedActions != 0 {
		t.Fatalf("unexpected stats after ingest: %+v", stats)
	}
	if stats.ByFailureClass["transient-infra"] != 1 || stats.ByFailureClass["reachability-wall"] != 1 {
		t.Fatalf("unexpected failure classes: %+v", stats.ByFailureClass)
	}

	again, err := IngestLogFeedback(LogFeedbackIngestOptions{Paths: []string{logPath}, MaxLines: 20})
	if err != nil {
		t.Fatalf("second ingest: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("duplicate ingest recorded %+v", again)
	}
}

func TestIngestLogFeedbackManagedQuickLookRetryLaterVersion(t *testing.T) {
	SetDataRoot(t.TempDir())
	logPath := filepath.Join(t.TempDir(), "hunt.log")
	body := "APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED: qlmanage thumbnail/preview requests are disabled under verify-gate managed host; use verify-vm -sip-on or signed GUI lane\n"
	if err := os.WriteFile(logPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	const oldID = "log-ingest-quicklook-managed-host-victim-launch-blocked"
	lead := "appleworm-log-health:quicklook-managed-host-victim-launch-blocked"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          oldID,
		Kind:        "action",
		Lead:        lead,
		ActionType:  "meta-evolve",
		CheapFilter: "old classifier",
		Oracle:      "old classifier",
	}); err != nil {
		t.Fatalf("record old action: %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           oldID,
		Kind:         "observation",
		Lead:         lead,
		Outcome:      "invalid",
		OracleResult: "quicklook-managed-host-victim-launch-blocked: old classifier",
		Artifact:     "hunt.log",
		FailureClass: "transient-infra",
		NextAction:   "modify",
		MemoryWrite:  "old classifier",
	}); err != nil {
		t.Fatalf("record old observation: %v", err)
	}

	records, err := IngestLogFeedback(LogFeedbackIngestOptions{Paths: []string{logPath}, MaxLines: 20})
	if err != nil {
		t.Fatalf("IngestLogFeedback: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records=%d, want corrected action/observation pair: %+v", len(records), records)
	}
	var obs FeedbackRecord
	for _, r := range records {
		if r.Kind == "observation" {
			obs = r
		}
	}
	if obs.ID != "log-ingest-quicklook-managed-host-victim-launch-blocked-retry-later" {
		t.Fatalf("corrected observation id=%q", obs.ID)
	}
	if obs.Outcome != "hold" || obs.FailureClass != "transient-infra" || obs.NextAction != "retry-later" {
		t.Fatalf("unexpected corrected classification: %+v", obs)
	}
	if obs.Artifact != logPath {
		t.Fatalf("artifact=%q, want log path %q", obs.Artifact, logPath)
	}
}

func TestIngestLogFeedbackDryRunDoesNotWrite(t *testing.T) {
	SetDataRoot(t.TempDir())
	logPath := filepath.Join(t.TempDir(), "overseer.out")
	if err := os.WriteFile(logPath, []byte("fatal runner exception\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	records, err := IngestLogFeedback(LogFeedbackIngestOptions{Paths: []string{logPath}, DryRun: true})
	if err != nil {
		t.Fatalf("dry-run ingest: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("dry-run records=%d, want pair", len(records))
	}
	if stats := FeedbackStatsFor(20); stats.Total != 0 {
		t.Fatalf("dry-run wrote feedback: %+v", stats)
	}
}
