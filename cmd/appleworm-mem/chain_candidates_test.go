package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/ips"
)

func TestChainCandidatesRefreshDryRunWritesNothingAndReports(t *testing.T) {
	old := learning.DataRoot()
	dir := t.TempDir()
	learning.SetDataRoot(dir)
	t.Cleanup(func() { learning.SetDataRoot(old) })
	rows := map[string]learning.Escalation{
		"a": {LeadKey: "a", Surface: "a-s", ComponentClass: "x", Requires: learning.PositionAppSandbox, Grants: learning.PositionUID501, GrantRung: ips.RungArbitraryWrite, Stage: learning.StageArtifact, Status: learning.StatusSubmitted},
		"b": {LeadKey: "b", Surface: "b-s", ComponentClass: "y", Requires: learning.PositionUID501, Grants: learning.PositionKernel, GrantRung: ips.RungArbitraryWrite, Stage: learning.StageBoundary, Status: learning.StatusOpen},
	}
	raw, _ := json.Marshal(rows)
	path := filepath.Join(dir, "escalations.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rep := buildChainCandidatesReport(refreshChainCandidates(true), true)
	if len(rep.Candidates) != 1 || rep.ComposableNow != 0 || rep.ByClass[string(learning.ImpactKernelRCEPAC)] != 1 || rep.Submitted != 1 || rep.DemandRows != 1 {
		t.Fatalf("report=%+v", rep)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(raw) {
		t.Fatalf("dry run modified the escalation ledger")
	}
	if cr := refreshChainCandidates(false); cr.DemandSet != 1 {
		t.Fatalf("live refresh must stamp the weakest link: %+v", cr)
	}
}
