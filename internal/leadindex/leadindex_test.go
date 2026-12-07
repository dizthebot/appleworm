package leadindex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRefreshBuildsLeadIndex(t *testing.T) {
	root := t.TempDir()
	sessionDir := filepath.Join(root, "appleworm-session-1")
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		t.Fatalf("mkdir session dir: %v", err)
	}

	payload := map[string]any{
		"finding_count": 1,
		"results": []any{
			map[string]any{
				"cell_id":    "cell-1",
				"provider":   "codex",
				"model":      "gpt-5.5",
				"status":     "success",
				"start_time": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
				"end_time":   time.Now().UTC().Format(time.RFC3339),
				"findings": []any{
					map[string]any{
						"id":           "finding-1",
						"cell_id":      "cell-1",
						"timestamp":    time.Now().UTC().Format(time.RFC3339),
						"type":         "signal",
						"severity":     "high",
						"description":  "TCC bypass chain candidate in com.apple.demo",
						"evidence":     "CMD: strings /System/Library/PrivateFrameworks/Demo.framework/Demo\nPATH: /System/Library/PrivateFrameworks/Demo.framework/Demo\nOUTPUT:\nTCC bypass chain evidence",
						"is_promising": true,
						"tags":         []string{"tcc", "sandbox"},
					},
				},
			},
		},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "findings.json"), data, 0o644); err != nil {
		t.Fatalf("write findings: %v", err)
	}

	idx, err := Refresh(root)
	if err != nil {
		t.Fatalf("refresh lead index: %v", err)
	}
	if idx.LeadCount != 1 {
		t.Fatalf("expected 1 lead, got %d", idx.LeadCount)
	}
	if len(idx.Clusters) == 0 {
		t.Fatal("expected at least one cluster")
	}
	if got := idx.Leads[0].Path; !strings.Contains(got, "hunts") {
		t.Fatalf("expected synthetic hunt path, got %q", got)
	}
	if got := idx.Clusters[0].Topic; !strings.Contains(strings.ToLower(got), "tcc") {
		t.Fatalf("expected tcc cluster topic, got %q", got)
	}

	writtenPath := filepath.Join(root, "state", "lead_index.json")
	written, err := os.ReadFile(writtenPath)
	if err != nil {
		t.Fatalf("read written lead index: %v", err)
	}
	var persisted Index
	if err := json.Unmarshal(written, &persisted); err != nil {
		t.Fatalf("unmarshal written lead index: %v", err)
	}
	if persisted.LeadCount != 1 || len(persisted.Leads) != 1 {
		t.Fatalf("unexpected persisted lead index: %+v", persisted)
	}
}

func TestRefreshBuildsLeadIndexFromLedger(t *testing.T) {
	root := t.TempDir()
	researchDir := filepath.Join(root, "data", "research")
	learningDir := filepath.Join(root, "data", "learning")
	if err := os.MkdirAll(researchDir, 0o755); err != nil {
		t.Fatalf("mkdir research dir: %v", err)
	}
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatalf("mkdir learning dir: %v", err)
	}

	ledger := `{"unix":1780989477,"surface":"sideeffect:tcc","strategy":"commpage-user","kind":"flag","reward":8,"sig":"flag|sideeffect:tcc|commpage-user","note":"FLAG_CAPTURED=commpage-user:register-value SIGNAL sig=11 FAR=0x08acf5210b466b0d"}`
	if err := os.WriteFile(filepath.Join(learningDir, "findings.jsonl"), []byte(ledger+"\n"), 0o644); err != nil {
		t.Fatalf("write ledger: %v", err)
	}

	idx, err := Refresh(researchDir)
	if err != nil {
		t.Fatalf("refresh lead index from ledger: %v", err)
	}
	if idx.LeadCount != 1 {
		t.Fatalf("expected 1 lead from ledger, got %d", idx.LeadCount)
	}
	if len(idx.Leads) != 1 {
		t.Fatalf("expected 1 lead entry, got %d", len(idx.Leads))
	}
	if got := idx.Leads[0].Title; !strings.Contains(strings.ToLower(got), "flag_captured") {
		t.Fatalf("expected flag-captured title, got %q", got)
	}
	if got := idx.Leads[0].Path; !strings.Contains(got, "hunts") {
		t.Fatalf("expected synthetic hunt path, got %q", got)
	}
	if len(idx.Clusters) == 0 {
		t.Fatal("expected at least one cluster from ledger")
	}
	if got := idx.Clusters[0].Topic; !strings.Contains(strings.ToLower(got), "tcc") {
		t.Fatalf("expected tcc cluster topic, got %q", got)
	}
}
