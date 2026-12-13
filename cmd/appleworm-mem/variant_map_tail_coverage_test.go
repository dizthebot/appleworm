package main

import (
	"fmt"
	"testing"
)

// TestYieldNextTailCoverageServesVariantMapBeyondWindow pins variant-map into the
// tail-coverage set. Measured 2026-12-13 on the runtime host: the apple-cves
// producer emitted actionable unmapped macOS 27.2/27.2.1 rows (CloudKit, configd
// and RemoteManagement root privesc; DiskArbitration, dyld and zsh sandbox
// escapes; 15 CoreStorage kernel rows; a CoreUtils no-interaction Bluetooth
// pairing bypass), but they ranked ~50+ while the hunter fetches a 40-row window
// (hunterYieldQueueFetchLimit), so no mapping cycle ever ran and none of those
// CVEs reached needs-diff. Mapping is a coverage engine like cve-miss-review:
// it never out-ranks concrete hunt work, so it needs the same guaranteed slot.
func TestYieldNextTailCoverageServesVariantMapBeyondWindow(t *testing.T) {
	const window = 40
	var items []yieldNextItem
	for i := 0; i < window; i++ {
		items = append(items, yieldNextItem{
			Kind:             yieldQueueKindHighRewardLead,
			Priority:         200,
			LeadKey:          fmt.Sprintf("reachable-parser:front-%02d", i),
			RewardCeilingUSD: 250000,
		})
	}
	items = append(items, yieldNextItem{
		Kind:             yieldQueueKindVariantMap,
		Priority:         154,
		LeadKey:          "apple-cve-cve-2026-86896-macos-27-2-cloudkit",
		RewardCeilingUSD: 100000,
	})

	got := reassertYieldNextTailCoverage(items, window)
	served := 0
	for _, item := range got[:minInt(window, len(got))] {
		if item.Kind == yieldQueueKindVariantMap {
			served++
		}
	}
	if served != 1 {
		t.Fatalf("variant-map rows in the %d-row served window = %d, want exactly 1 tail slot", window, served)
	}
	if len(got) != len(items) {
		t.Fatalf("tail coverage must reorder, not drop: got %d rows, want %d", len(got), len(items))
	}
}

// TestYieldNextTailCoverageVariantMapNoOpWithoutBacklog: no unmapped row, no slot taken.
func TestYieldNextTailCoverageVariantMapNoOpWithoutBacklog(t *testing.T) {
	var items []yieldNextItem
	for i := 0; i < 45; i++ {
		items = append(items, yieldNextItem{Kind: yieldQueueKindHighRewardLead, Priority: 200, LeadKey: fmt.Sprintf("reachable-parser:front-%02d", i)})
	}
	got := reassertYieldNextTailCoverage(items, 40)
	for i := range got {
		if got[i].LeadKey != items[i].LeadKey {
			t.Fatalf("no variant-map backlog must leave the window untouched; index %d changed to %q", i, got[i].LeadKey)
		}
	}
}
