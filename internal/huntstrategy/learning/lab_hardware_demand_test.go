package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeHardwareDemandRow(t *testing.T, r FeedbackRecord) {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

func TestLabHardwareDemandQueueDedupesTypedCapabilityAndRanks(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot); ResetLabResourcesCache() })
	config := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(config, []byte("version: 1\ntart:\n  clone_prefix: appleworm\n  sip_off_base: off\n  sip_on_base: on\n  protected_bases: [off, on]\nhardware: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_LAB_RESOURCES_CONFIG", config)
	ResetLabResourcesCache()

	for _, r := range []FeedbackRecord{
		{Unix: 10, Kind: "observation", Lead: "lead-a", FailureClass: "transient-infra", FailureSubtype: "hardware-absent", RequiredCapability: "bluetooth-bredr-l2cap-emitter", RequiredResource: "Linux BlueZ raw-HCI dongle", LeadPriority: 90},
		{Unix: 20, Kind: "observation", Lead: "lead-b", FailureClass: "transient-infra", FailureSubtype: "hardware-absent", RequiredCapability: "bluetooth-bredr-l2cap-emitter", RequiredResource: "ESP32 BR/EDR board", LeadPriority: 120},
		{Unix: 30, Kind: "observation", Lead: "lead-c", FailureClass: "transient-infra", FailureSubtype: "hardware-absent"},
	} {
		writeHardwareDemandRow(t, r)
	}

	got := LabHardwareDemandQueue(0)
	if len(got) != 2 {
		t.Fatalf("got %d demand groups: %+v", len(got), got)
	}
	if got[0].Capability != "bluetooth-bredr-l2cap-emitter" || got[0].LeadCount != 2 || got[0].Hits != 2 || got[0].MaxPriority != 120 {
		t.Fatalf("top demand = %+v", got[0])
	}
	if got[1].Typed || got[1].Capability != "" {
		t.Fatalf("missing capability must remain visible and untyped: %+v", got[1])
	}
}

func TestLabHardwareDemandQueueRetiresOnlyMatchingCapability(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot); ResetLabResourcesCache() })
	config := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(config, []byte("version: 1\ntart:\n  clone_prefix: appleworm\n  sip_off_base: off\n  sip_on_base: on\n  protected_bases: [off, on]\nhardware:\n  - id: wifi\n    type: radio\n    status: available\n    capabilities: [wifi-frame-injection]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_LAB_RESOURCES_CONFIG", config)
	ResetLabResourcesCache()
	writeHardwareDemandRow(t, FeedbackRecord{Kind: "observation", Lead: "lead-a", FailureClass: "transient-infra", FailureSubtype: "hardware-absent", RequiredCapability: "bluetooth-bredr-l2cap-emitter"})
	if got := LabHardwareDemandQueue(0); len(got) != 1 {
		t.Fatalf("unrelated hardware retired demand: %+v", got)
	}

	if err := os.WriteFile(config, []byte("version: 1\ntart:\n  clone_prefix: appleworm\n  sip_off_base: off\n  sip_on_base: on\n  protected_bases: [off, on]\nhardware:\n  - id: bt\n    type: radio\n    status: available\n    capabilities: [bluetooth-bredr-l2cap-emitter]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ResetLabResourcesCache()
	if got := LabHardwareDemandQueue(0); len(got) != 0 {
		t.Fatalf("matching hardware did not retire demand: %+v", got)
	}
}

func TestLabHardwareDemandQueueNeverInfersCapabilityFromProse(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot); ResetLabResourcesCache() })
	config := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(config, []byte("version: 1\ntart:\n  clone_prefix: appleworm\n  sip_off_base: off\n  sip_on_base: on\n  protected_bases: [off, on]\nhardware: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_LAB_RESOURCES_CONFIG", config)
	ResetLabResourcesCache()
	writeHardwareDemandRow(t, FeedbackRecord{Kind: "observation", Lead: "lead-a", FailureClass: "transient-infra", FailureSubtype: "hardware-absent", RequiredResource: "bluetooth-bredr-l2cap-emitter", OracleResult: "needs bluetooth"})
	got := LabHardwareDemandQueue(0)
	if len(got) != 1 || got[0].Typed || got[0].Capability != "" {
		t.Fatalf("prose inferred capability: %+v", got)
	}
}

func TestFeedbackRejectsNegativeLabDemandPriority(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })
	_, err := RecordFeedback(FeedbackRecord{Kind: "action", Lead: "lead-a", ActionType: "meta-evolve", Target: "lab", Input: "x", CheapFilter: "x", Oracle: "x", ExpectedArtifact: "x", StopRule: "x", LeadPriority: -1})
	if err == nil {
		t.Fatal("negative priority accepted")
	}
}
