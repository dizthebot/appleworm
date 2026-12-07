// appleworm-autonomous/internal/cve/intelligence_test.go
package cve

import (
	"testing"
	"time"
)

func TestFilterExternalCVEs(t *testing.T) {
	cves := []CVEEntry{
		{ID: "CVE-2024-1234", Keywords: []string{"USB", "parsing"}, PatchDate: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)},
		{ID: "CVE-2024-5678", Keywords: []string{"internal", "syscall"}, PatchDate: time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)},
		{ID: "CVE-2023-9999", Keywords: []string{"Thunderbolt", "buffer"}, PatchDate: time.Date(2023, 12, 1, 0, 0, 0, 0, time.UTC)},
	}

	filter := ExternalSurfaceFilter{
		Keywords: []string{"USB", "Thunderbolt", "Bluetooth", "wireless", "DFU"},
		SinceDate: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}

	filtered := FilterExternalCVEs(cves, filter)

	if len(filtered) != 1 {
		t.Errorf("Expected 1 CVE, got %d", len(filtered))
	}
	if filtered[0].ID != "CVE-2024-1234" {
		t.Errorf("Expected CVE-2024-1234, got %s", filtered[0].ID)
	}
}

func TestRankTargetsByPayout(t *testing.T) {
	targets := []VulnTarget{
		{Binary: "DeviceInterface.framework", Function: "processConfig", Protocol: "USB", Interface: "external", Reachable: true},
		{Binary: "configd", Function: "parseData", Protocol: "internal", Interface: "XPC", Reachable: false},
	}

	patterns := []VulnPattern{
		{Component: "DeviceInterface", Confidence: 0.9},
	}

	rankings := RankTargetsByPayout(targets, patterns)

	if len(rankings) != 2 {
		t.Errorf("Expected 2 rankings, got %d", len(rankings))
	}

	// Higher scoring target should be first
	if rankings[0].Score <= rankings[1].Score {
		t.Errorf("Rankings not properly sorted by score")
	}

	if rankings[0].PayoutTier != "$100K+" {
		t.Errorf("Expected high payout tier for external USB target, got %s", rankings[0].PayoutTier)
	}
}