package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestYieldNextDiffedAppleCVENeedsReachServesRuntimeReachTask(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-10-02","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))
	evidence := filepath.Join(dir, "work", "leads", "yield_apple-cve-cve-2026-84558-macos-27-kernel", "evidence", "leaf-audit.md")
	writeTestFile(t, evidence, "changed_leaf=IOVideoDevice::free\nTARGET_TRIGGER_SENT=0\nfailure_subtype=runtime-path-unresolved\n")
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-84558",
		AdvisoryURL:     "https://support.apple.com/en-us/149035",
		ReleaseName:     "macOS Golden Gate 27",
		ReleaseDate:     "14 Sep 2026",
		Product:         "macOS",
		Version:         "27",
		Component:       "Kernel",
		Impact:          "An app may be able to cause unexpected system termination",
		Description:     "A double free issue was addressed with improved memory management.",
		Category:        "memory_corruption",
		VulnClass:       "memory safety",
		TargetImages:    []string{"com.apple.iokit.IOVideoFamily"},
		Status:          "diffed",
		StatusSubstatus: intelligence.AppleCVESubstatusNeedsReach,
		StatusReason:    "variant diff leaf attributed; runtime reachability unresolved",
		Priority:        90,
		DiffEvidence:    evidence,
		LeadKey:         "apple-cve-cve-2026-84558-macos-27-kernel",
	})

	items := yieldNextItems(yieldNextOptions{Limit: 10, MinReward: 0, StaleDays: 3, PackageRoot: ""})
	var got yieldNextItem
	for _, item := range items {
		if item.LeadKey == "apple-cve-cve-2026-84558-macos-27-kernel" {
			got = item
			break
		}
	}
	if got.LeadKey == "" {
		t.Fatalf("needs-reach CVE row not surfaced; items=%+v", items)
	}
	if got.Kind != "variant-triage" || got.Stage != "runtime-reach" || got.Status != intelligence.AppleCVESubstatusNeedsReach {
		t.Fatalf("unexpected needs-reach item shape: %+v", got)
	}
	if strings.Contains(got.NextCommand, "bounded reach pass") || strings.Contains(got.NextCommand, "TARGET_TRIGGER_SENT") {
		t.Fatalf("typed needs-reach next_command must stay a single executor command: %s", got.NextCommand)
	}
	for _, want := range []string{"runtime reachability artifact", "TARGET_TRIGGER_SENT", "current-build service/userclient/entrypoint"} {
		if !strings.Contains(got.RequiredArtifact, want) {
			t.Fatalf("required_artifact missing %q: %s", want, got.RequiredArtifact)
		}
	}
	if !strings.Contains(got.RejectIf, "generic diff triage") {
		t.Fatalf("needs-reach contract too weak: required=%q reject=%q", got.RequiredArtifact, got.RejectIf)
	}
}

func TestYieldNextDiffedAppleCVENeedsReachDoesNotReexecuteGeneratedTriageIndex(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-10-02","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))
	lead := "apple-cve-cve-2026-64764-ios-26-6-scenekit"
	evidence := filepath.Join(dir, "work", "leads", "applecvecve202664764ios266scenekit", "evidence", "APPLEWORM-VARIANT-TRIAGE-INDEX.md")
	writeTestFile(t, evidence, `# APPLEWORM Apple CVE Variant Triage
LEAD: apple-cve-cve-2026-64764-ios-26-6-scenekit
TARGET_IMAGES: /System/Library/Frameworks/SceneKit.framework/SceneKit
CHANGED_LEAF: __ZN9AnimCodec20ComputeAdjacencyInfoEPKiS1_iiiRNS_26StaticAdjacencyInformationE
TARGET_TRIGGER_SENT: 0
TRIAGE_STATE: needs-reach
`)
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-64764",
		AdvisoryURL:     "https://support.apple.com/en-us/128066",
		ReleaseName:     "iOS 26.6 and iPadOS 26.6",
		ReleaseDate:     "27 Jul 2026",
		Product:         "iOS",
		Version:         "26.6",
		Component:       "SceneKit",
		Impact:          "Processing maliciously crafted file may lead unexpected app termination or arbitrary code execution",
		Category:        "remote_code_execution",
		VulnClass:       "memory corruption",
		TargetImages:    []string{"/System/Library/Frameworks/SceneKit.framework/SceneKit"},
		Status:          "diffed",
		StatusSubstatus: intelligence.AppleCVESubstatusNeedsReach,
		StatusReason:    "variant diff leaf attributed; runtime reachability unresolved",
		Priority:        112,
		DiffEvidence:    evidence,
		LeadKey:         lead,
	})

	items := yieldNextItems(yieldNextOptions{Limit: 10, MinReward: 100000, StaleDays: 3, PackageRoot: ""})
	got := findYieldNextItem(items, func(item yieldNextItem) bool {
		return item.Kind == "variant-triage" && item.LeadKey == lead
	})
	if got == nil {
		t.Fatalf("items=%+v, want needs-reach row", items)
	}
	if got.ExecutionIntent != nil || strings.Contains(got.NextCommand, "yield-plan execute -kind apple-cve-variant-triage") {
		t.Fatalf("needs-reach triage index must not rerun generic triage executor: %+v", *got)
	}
	if !strings.Contains(got.StatusNote, "bounded reach pass required") {
		t.Fatalf("needs-reach row should demand reach enrichment, got status note %q", got.StatusNote)
	}
}
