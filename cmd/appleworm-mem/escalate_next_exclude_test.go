package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func escalateNextLeadKey(t *testing.T, args ...string) string {
	t.Helper()
	learning.ReleaseWorker("w-exclude")
	out := captureStdout(t, func() { cmdEscalateNext(append([]string{"-worker", "w-exclude"}, args...)) })
	if out == "" {
		return ""
	}
	var e learning.Escalation
	if err := json.Unmarshal([]byte(out), &e); err != nil {
		t.Fatalf("escalate-next output is not JSON: %q: %v", out, err)
	}
	return e.LeadKey
}

func TestEscalateNextExcludeFlagSkipsTopAndAliasTwins(t *testing.T) {
	dataRoot := filepath.Join(t.TempDir(), "data", "learning")
	learning.SetDataRoot(dataRoot)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_RESEARCH_INTEL", filepath.Join(t.TempDir(), "absent.json"))
	row := func(key string, progress int64) learning.Escalation {
		return learning.Escalation{LeadKey: key, Surface: "QL", Stage: learning.StageArtifact, Status: learning.StatusOpen, Evidence: "e", OpenedUnix: 1, LastProgressUnix: progress}
	}
	body, _ := json.Marshal(map[string]learning.Escalation{
		"top|a:b,c":       row("top|a:b,c", 300),
		"yield:top|a:b,c": row("yield:top|a:b,c", 290),
		"second":          row("second", 200),
		"third":           row("third", 100),
	})
	writeTestFile(t, filepath.Join(dataRoot, "escalations.json"), string(body))

	if got := escalateNextLeadKey(t); got != "top|a:b,c" && got != "yield:top|a:b,c" {
		t.Fatalf("no flag must return the top candidate (an alias of top), got %q", got)
	}
	// Excluding one alias twin (with | : , in the key) must skip both twins.
	if got := escalateNextLeadKey(t, "-exclude", "top|a:b,c"); got != "second" {
		t.Fatalf("-exclude top must return second, got %q", got)
	}
	if got := escalateNextLeadKey(t, "-exclude", "yield:top|a:b,c"); got != "second" {
		t.Fatalf("excluding the yield: twin must also skip the bare twin, got %q", got)
	}
	// Repeatable.
	if got := escalateNextLeadKey(t, "-exclude", "top|a:b,c", "-exclude", "second"); got != "third" {
		t.Fatalf("two -exclude flags must return third, got %q", got)
	}
	if got := escalateNextLeadKey(t, "-exclude", "top|a:b,c", "-exclude", "second", "-exclude", "third"); got != "" {
		t.Fatalf("excluding everything must print nothing, got %q", got)
	}
}
