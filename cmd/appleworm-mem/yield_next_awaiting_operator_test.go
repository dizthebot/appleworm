package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const awaitingTestLead = "reachable-parser:quarantine_kext_xattr_parser__local_app_-__kernel_-com_apple_security_quarantine_info_parse"

func awaitingPackage(t *testing.T, dataRoot, name string, rec map[string]any) {
	t.Helper()
	dir := filepath.Join(filepath.Dir(filepath.Dir(dataRoot)), "submissions", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rec)
	writeTestFile(t, filepath.Join(dir, "PACKAGE_STATUS.json"), string(raw))
	learning.ResetPackageStatusIndexCache()
}

func awaitingRows() []yieldNextItem {
	chainKey := "leak|lead:yield:" + awaitingTestLead
	var items []yieldNextItem
	for _, kind := range []string{"conversion-pressure", "chain-upgrade", "target-flag-upgrade", "stale-stage", "high-reward-lead"} {
		items = append(items, yieldNextItem{Kind: kind, Priority: 173, LeadKey: chainKey, NextCommand: "x"})
	}
	items = append(items,
		yieldNextItem{Kind: "chain-synthesis", Priority: 30, LeadKey: "chain-synthesis:" + chainKey, NextCommand: "x"},
		yieldNextItem{Kind: "conversion-pressure", Priority: 172, LeadKey: "yield:" + awaitingTestLead, NextCommand: "x"},
		yieldNextItem{Kind: "package-upgrade", Priority: 150, LeadKey: chainKey, NextCommand: "x"},
		yieldNextItem{Kind: "blocker-unlock", Priority: 150, LeadKey: chainKey, NextCommand: "x"},
		yieldNextItem{Kind: "conversion-pressure", Priority: 171, LeadKey: "unrelated-open-lead-with-a-long-enough-key", NextCommand: "x"},
		// Multi-root chain whose sorted roots end with the parked lead: distinct cross-lead work.
		yieldNextItem{Kind: "chain-synthesis", Priority: 29, LeadKey: multiRootChainKey(), NextCommand: "x"},
	)
	return items
}

func TestYieldLanesSkipAwaitingOperatorLeadThroughSharedPredicate(t *testing.T) {
	dataRoot := filepath.Join(t.TempDir(), "data", "learning")
	learning.SetDataRoot(dataRoot)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	body, _ := json.Marshal(map[string]learning.Escalation{
		awaitingTestLead: {LeadKey: awaitingTestLead, Surface: "QL", Stage: learning.StageArtifact, Status: learning.StatusOpen, Evidence: "e", OpenedUnix: 1, LastProgressUnix: 100},
		"unrelated-open-lead-with-a-long-enough-key": {LeadKey: "unrelated-open-lead-with-a-long-enough-key", Surface: "QL", Stage: learning.StageArtifact, Status: learning.StatusOpen, Evidence: "e", OpenedUnix: 1, LastProgressUnix: 100},
	})
	writeTestFile(t, filepath.Join(dataRoot, "escalations.json"), string(body))
	awaitingPackage(t, dataRoot, "1797213194-Quarantine-kext-setinfo", map[string]any{
		"status": "gated-review", "owner": "operator", "lead": "yield:" + awaitingTestLead, "updated_unix": time.Now().Unix(),
	})

	served := servedKeys(filterAutonomousBlockedProducerRows(awaitingRows()))
	chainKey := "leak|lead:yield:" + awaitingTestLead
	for _, kind := range []string{"conversion-pressure", "chain-upgrade", "target-flag-upgrade", "stale-stage", "high-reward-lead"} {
		if served[kind+"|"+chainKey] {
			t.Fatalf("%s row for an awaiting-operator lead must be withheld; served=%v", kind, served)
		}
	}
	if served["chain-synthesis|chain-synthesis:"+chainKey] || served["conversion-pressure|yield:"+awaitingTestLead] {
		t.Fatalf("wrapper/alias spellings of the lead must be withheld; served=%v", served)
	}
	if !served["chain-synthesis|"+multiRootChainKey()] {
		t.Fatalf("a multi-root chain that merely ends with the parked lead is distinct cross-lead work and must stay served (identity is exact, never a key suffix); served=%v", served)
	}
	for _, kept := range []string{"package-upgrade|" + chainKey, "blocker-unlock|" + chainKey, "conversion-pressure|unrelated-open-lead-with-a-long-enough-key"} {
		if !served[kept] {
			t.Fatalf("%s must stay served; served=%v", kept, served)
		}
	}

	// Owner flips back to autonomous: the lead is served again with no ledger edit.
	awaitingPackage(t, dataRoot, "1797213194-Quarantine-kext-setinfo", map[string]any{
		"status": "gated-review", "owner": "autonomous", "lead": "yield:" + awaitingTestLead, "updated_unix": time.Now().Unix(),
	})
	served = servedKeys(filterAutonomousBlockedProducerRows(awaitingRows()))
	if !served["conversion-pressure|"+chainKey] {
		t.Fatalf("owner back to autonomous must re-admit the lead; served=%v", served)
	}
}

func TestEscalateNextAndListOpenSkipAwaitingOperatorLead(t *testing.T) {
	dataRoot := filepath.Join(t.TempDir(), "data", "learning")
	learning.SetDataRoot(dataRoot)
	t.Cleanup(func() { learning.SetDataRoot("data/learning"); learning.ResetPackageStatusIndexCache() })
	body, _ := json.Marshal(map[string]learning.Escalation{
		awaitingTestLead: {LeadKey: awaitingTestLead, Surface: "QL", Stage: learning.StageArtifact, Status: learning.StatusOpen, Evidence: "e", OpenedUnix: 1, LastProgressUnix: 100},
	})
	writeTestFile(t, filepath.Join(dataRoot, "escalations.json"), string(body))
	awaitingPackage(t, dataRoot, "1797213194-Quarantine", map[string]any{
		"status": "gated-review", "owner": "operator", "lead": "yield:" + awaitingTestLead, "updated_unix": time.Now().Unix(),
	})
	if got := learning.ListEscalations("open"); len(got) != 0 {
		t.Fatalf("yield lanes read ListEscalations(open); awaiting-operator lead must be absent, got %d", len(got))
	}
	if _, ok := learning.NextEscalation("w", 60); ok {
		t.Fatal("escalate-next must not lease an awaiting-operator lead")
	}
	if got := learning.ListEscalations(""); len(got) != 1 {
		t.Fatalf("the escalation must not be dropped from the ledger, got %d", len(got))
	}
}

func multiRootChainKey() string {
	return "chain-synthesis:aaaa-distinct-root-lead-key-for-a-cross-lead-chain:leak|lead:yield:" + awaitingTestLead
}
