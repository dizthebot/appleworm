package learning

import (
	"os"
	"strings"
	"testing"
)

func TestImportStaticLeadAndListLatest(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead, err := ImportStaticLead(StaticLead{
		Source:                  "unit",
		SourceBuild:             "25G72",
		ImagePath:               "/System/Library/Extensions/Example.kext/Contents/MacOS/Example",
		Function:                "Example::parse",
		PatternKind:             "trusted-length-index",
		TrustedField:            "count@0x10",
		RequiredRuntimeArtifact: "distinct Apple victim crash or kernel log showing count@0x10 reached Example::parse",
	})
	if err != nil {
		t.Fatal(err)
	}
	if lead.ID == "" || !strings.HasPrefix(lead.ID, "static-lead:") {
		t.Fatalf("generated id = %q, want static-lead prefix", lead.ID)
	}
	if lead.Status != "open" {
		t.Fatalf("status=%q, want open", lead.Status)
	}
	rows := StaticLeads()
	if len(rows) != 1 {
		t.Fatalf("static leads=%d, want 1: %+v", len(rows), rows)
	}
	if rows[0].ID != lead.ID || rows[0].Function != "Example::parse" {
		t.Fatalf("listed lead mismatch: %+v", rows[0])
	}
	if _, err := os.Stat(StaticLeadFile()); err != nil {
		t.Fatalf("static lead file not written: %v", err)
	}
}

func TestImportStaticLeadRequiresRuntimeArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	_, err := ImportStaticLead(StaticLead{
		ImagePath:   "/System/Library/PrivateFrameworks/Example.framework/Example",
		Function:    "ExampleDecode",
		PatternKind: "trusted-length-index",
	})
	if err == nil {
		t.Fatal("static-only lead without required runtime artifact was accepted")
	}
	if !strings.Contains(err.Error(), "required_runtime_artifact") {
		t.Fatalf("error=%q, want required_runtime_artifact", err)
	}
	if rows := StaticLeads(); len(rows) != 0 {
		t.Fatalf("invalid static lead should not be persisted: %+v", rows)
	}
}

func TestStaticLeadDuplicateIDListsNewestRowOnly(t *testing.T) {
	SetDataRoot(t.TempDir())
	base := StaticLead{
		ID:                      "Example Static Lead",
		ImagePath:               "/System/Library/Frameworks/Example.framework/Example",
		Function:                "ExampleDecode",
		PatternKind:             "trusted-length-index",
		TrustedField:            "length@0x20",
		RequiredRuntimeArtifact: "distinct Apple consumer crash/log/readback",
		Unix:                    100,
	}
	first, err := ImportStaticLead(base)
	if err != nil {
		t.Fatal(err)
	}
	base.Unix = 200
	base.Status = "hold"
	base.Notes = "newer static audit note"
	second, err := ImportStaticLead(base)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != "example-static-lead" || second.ID != first.ID {
		t.Fatalf("canonical duplicate ids not stable: first=%q second=%q", first.ID, second.ID)
	}
	rows := StaticLeads()
	if len(rows) != 1 {
		t.Fatalf("duplicate id should list once, got %d rows: %+v", len(rows), rows)
	}
	if rows[0].Unix != 200 || rows[0].Status != "hold" || rows[0].Notes != "newer static audit note" {
		t.Fatalf("latest duplicate row not selected: %+v", rows[0])
	}
	if got, ok := StaticLeadByID("EXAMPLE STATIC LEAD"); !ok || got.Unix != 200 {
		t.Fatalf("StaticLeadByID missed canonical latest row: ok=%v row=%+v", ok, got)
	}
}

func TestSupersedeStalePriorBuildLeads(t *testing.T) {
	SetDataRoot(t.TempDir())
	mk := func(id, build string) StaticLead {
		return StaticLead{
			ID:                      id,
			TargetBuild:             build,
			ImagePath:               "/x",
			RuleID:                  "capability-deputy.intersection",
			BacktestID:              "bt",
			PatternKind:             "authorization-state-confusion",
			RequiredRuntimeArtifact: "Gate-0 proof: x",
			Status:                  "open",
		}
	}
	if _, err := ImportStaticLead(mk("static-lead:capability-deputy-old:aaa", "26B118")); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportStaticLead(mk("static-lead:capability-deputy-new:bbb", "26C5056a")); err != nil {
		t.Fatal(err)
	}
	n, err := SupersedeStalePriorBuildLeads("capability-deputy.intersection", "26C5056a")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("superseded=%d want 1", n)
	}
	status := map[string]string{}
	for _, l := range StaticLeads() {
		status[l.ID] = l.Status
	}
	if got := status["static-lead:capability-deputy-old:aaa"]; got != "superseded" {
		t.Fatalf("old-build lead status=%q want superseded", got)
	}
	if got := status["static-lead:capability-deputy-new:bbb"]; got != "open" {
		t.Fatalf("current-build lead status=%q want open", got)
	}
}
