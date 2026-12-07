package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestEscalateCloseHelper(t *testing.T) {
	if os.Getenv("APPLEWORM_TEST_ESCALATE_CLOSE_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			learning.SetDataRoot("data/learning")
			cmdEscalateClose(os.Args[i+1:])
			return
		}
	}
	t.Fatal("missing helper argv separator")
}

func TestEscalateCloseDistinguishesMissingRowFromRejectedWall(t *testing.T) {
	const completeWall = "hard_wall:primitive=fixture; flag=n/a; failed=fixture; alternate=fixture; root_cause=fixture"
	for _, tc := range []struct {
		name       string
		exists     bool
		wall       string
		wantCode   int
		wantOutput string
		wantStatus string
	}{
		{"missing row with complete wall", false, completeWall, 3, "no-escalation-row", ""},
		{"missing row with weak wall", false, "incomplete note", 3, "no-escalation-row", ""},
		{"existing row with weak wall", true, "incomplete note", 0, "kept-open", "open"},
		{"existing row with complete wall", true, completeWall, 0, "walled", "walled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			ledger := filepath.Join(root, "data", "learning", "escalations.json")
			if tc.exists {
				if err := os.MkdirAll(filepath.Dir(ledger), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(ledger, []byte(`{"fixture":{"lead_key":"fixture","surface":"CLI fixture","status":"open","stage":"boundary"}}`), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestEscalateCloseHelper$", "--", "-lead", "fixture", "-wall", tc.wall)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "APPLEWORM_TEST_ESCALATE_CLOSE_HELPER=1")
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					code = exit.ExitCode()
				} else {
					t.Fatalf("launch CLI: %v", err)
				}
			}
			if code != tc.wantCode || !strings.Contains(string(out), tc.wantOutput) {
				t.Fatalf("exit=%d output=%q, want exit=%d containing %q", code, out, tc.wantCode, tc.wantOutput)
			}
			raw, err := os.ReadFile(ledger)
			if !tc.exists {
				if !os.IsNotExist(err) {
					t.Fatalf("missing escalation must not create a row: read error=%v bytes=%s", err, raw)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var rows map[string]learning.Escalation
			if err := json.Unmarshal(raw, &rows); err != nil {
				t.Fatal(err)
			}
			row := rows["fixture"]
			if len(rows) != 1 || string(row.Status) != tc.wantStatus {
				t.Fatalf("wrong state after close: %+v", rows)
			}
			if tc.wantStatus == "open" && (row.Attempts != 1 || row.NextMutation != tc.wall) {
				t.Fatalf("rejected wall lost progress bookkeeping: %+v", row)
			}
			if tc.wantStatus == "walled" && !strings.Contains(row.WallReason, "primitive=fixture") {
				t.Fatalf("accepted wall lost reason: %+v", row)
			}
		})
	}
}
