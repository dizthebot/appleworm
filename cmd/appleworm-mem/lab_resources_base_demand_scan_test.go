package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// -base-demand is the oracle the host reaper (victim-base release) and tart-base-refresh (stale managed-base
// delete) gate DELETION on. A bounded feedback scan hides older-but-open demand from exactly those callers,
// so -limit must not narrow it: live 2026-12-14, `-limit 5000` saw 2 demanded builds out of the 11 a full scan
// reports, while the victim builder (full scan) was building one of the hidden ones.
func TestLabResourcesBaseDemandIgnoresScanLimit(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(dir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	f, err := os.OpenFile(filepath.Join(dir, "feedback.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	write := func(r learning.FeedbackRecord) {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	// One older typed lab-base-absent demand row, then newer unrelated rows that push it out of a small window.
	write(learning.FeedbackRecord{Kind: "observation", Lead: "old-demand-lead", Outcome: "hold", OracleResult: "absent",
		Artifact: "NONE", FailureClass: "transient-infra", FailureSubtype: "lab-base-absent", RequiredBuild: "25F84",
		NextAction: "retry-later", MemoryWrite: "none"})
	for _, lead := range []string{"newer-a", "newer-b", "newer-c"} {
		write(learning.FeedbackRecord{Kind: "observation", Lead: lead, Outcome: "hold", OracleResult: "absent",
			Artifact: "NONE", FailureClass: "transient-infra", FailureSubtype: "gui-session", NextAction: "retry-later",
			MemoryWrite: "none"})
	}
	f.Close()

	out := captureStdout(t, func() { cmdLabResources([]string{"-base-demand", "-json", "-limit", "2"}) })
	var rows []learning.LabBaseDemand
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rows); err != nil {
		t.Fatalf("parse -base-demand json %q: %v", out, err)
	}
	for _, r := range rows {
		if r.Build == "25F84" {
			return
		}
	}
	t.Fatalf("-base-demand -limit 2 hid the older open demand for 25F84: %s", out)
}
