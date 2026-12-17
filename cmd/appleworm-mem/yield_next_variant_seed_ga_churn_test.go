package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Persisted removed_function batches written before the producer's seed->GA
// gate (26A5425a->26A428 CoreBluetooth sub_19c17759c, queue rank 3 on
// 2026-10-09) must not be served; a GA->GA removed_function row in the same
// tree must still be served.
func TestYieldNextDropsPersistedSeedToGARemovedFunctionRows(t *testing.T) {
	t.Chdir(t.TempDir())
	stubHostOSForYieldNext(t, "27.0.1", "26A434")
	leadsDir := filepath.Join("work", "variant-diff", "leads")
	if err := os.MkdirAll(leadsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, id, oldLabel, newLabel string) {
		body, _ := json.Marshal([]map[string]any{{
			"id": id, "source": "ipsw-cross-version-diff", "lead_type": "removed_function",
			"target_binary":   "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
			"target_function": "sub_19c17759c", "changed_function": "sub_19c17759c",
			"old_version": oldLabel, "new_version": newLabel, "confidence": 0.6, "rank": 0.5,
			"hypothesis": "removed", "evidence": "census", "tags": []string{"ipsw", "cross-version", "removed-code"},
		}})
		if err := os.WriteFile(filepath.Join(leadsDir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("26A5425a__26A428__arm64e__seedga.json", "ipswxd-seedga-churn", "27.0 (26A5425a)", "27.0 (26A428)")
	write("26A428__26A434__arm64e__gaga.json", "ipswxd-gaga-real", "27.0 (26A428)", "27.0.1 (26A434)")

	var served []string
	for _, item := range yieldNextFromVariantDiffLeads(yieldNextOptions{}) {
		raw, _ := json.Marshal(item)
		served = append(served, string(raw))
	}
	joined := strings.Join(served, "\n")
	if strings.Contains(joined, "ipswxd-seedga-churn") {
		t.Fatalf("seed->GA removed_function row must not be served:\n%s", joined)
	}
	if !strings.Contains(joined, "ipswxd-gaga-real") {
		t.Fatalf("GA->GA removed_function row must still be served, got:\n%s", joined)
	}
}
