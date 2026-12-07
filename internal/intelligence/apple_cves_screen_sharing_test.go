package intelligence

import (
	"reflect"
	"testing"
)

func TestScreenSharingServerComponentMapsToScreensharingd(t *testing.T) {
	want := []string{"/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"}
	got := TargetImagesForAppleComponent("Screen Sharing Server", "")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Screen Sharing Server targets=%v, want %v", got, want)
	}
}

func TestAppleCVERepairReconcilesCoveredScreenSharingTargetMapCue(t *testing.T) {
	source := AppleCVEResearchIntelSource(AppleCVEResearchIntelOptions{})
	staleCueID := "apple-cve-target-map-cve-2026-43760-macos-14-8-8-screen-sharing-server"
	manifest := EmptyResearchIntelManifest()
	manifest.Sources = []ResearchIntelSource{source}
	manifest.Cues = []ResearchIntelCue{{
		ID:                  staleCueID,
		Title:               "CVE-2026-43760 macOS 14.8.8 Screen Sharing Server target-map repair",
		Component:           "Screen Sharing Server",
		ArtifactRequirement: "concrete target mapping",
		SourceIDs:           []string{source.ID},
	}}

	row := appleCVEMissReviewCompleteFixture(AppleCVEMatrixRow{
		CVEID:           "CVE-2026-43760",
		Product:         "macOS",
		Version:         "14.8.8",
		Component:       "Screen Sharing Server",
		TargetImages:    TargetImagesForAppleComponent("Screen Sharing Server", ""),
		Status:          "covered",
		StatusSubstatus: "closed",
		StatusReason:    "marked covered",
		LeadKey:         "apple-cve-cve-2026-43760-macos-14-8-8-screen-sharing-server",
	})
	generated := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
	if len(generated.NewCues) != 0 {
		t.Fatalf("covered Screen Sharing row regenerated cues=%+v", generated.NewCues)
	}

	removed, added, err := manifest.UpsertGeneratedSource(source, generated.NewCues)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 || added != 0 || len(manifest.Cues) != 0 {
		t.Fatalf("reconcile removed=%d added=%d cues=%+v, want stale cue removed only", removed, added, manifest.Cues)
	}
	if !reflect.DeepEqual(row.TargetImages, []string{"/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"}) || row.Status != "covered" || row.StatusSubstatus != "closed" {
		t.Fatalf("reconciliation changed terminal row=%+v", row)
	}
}

func TestAppleCVERepairKeepsUnmappedScreenSharingTargetMapCue(t *testing.T) {
	row := appleCVEMissReviewCompleteFixture(AppleCVEMatrixRow{
		CVEID:           "CVE-2026-99999",
		Product:         "macOS",
		Version:         "14.8.9",
		Component:       "Screen Sharing Server",
		Category:        "remote_code_execution",
		VulnClass:       "memory safety",
		Status:          "unmapped",
		StatusSubstatus: "needs-target-map",
		StatusReason:    "concrete target unresolved",
		LeadKey:         "apple-cve-cve-2026-99999-macos-14-8-9-screen-sharing-server",
	})

	generated := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
	if len(generated.NewCues) != 1 {
		t.Fatalf("unmapped Screen Sharing cues=%+v, want one actionable target-map cue", generated.NewCues)
	}
	if got := generated.NewCues[0].ID; got != "apple-cve-target-map-cve-2026-99999-macos-14-8-9-screen-sharing-server" {
		t.Fatalf("unmapped Screen Sharing cue id=%q", got)
	}
}
