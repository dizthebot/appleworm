package learning

import (
	"os"
	"path/filepath"
	"testing"
)

const coverageKeyHeader = "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n"

func installCoverageKeyTargets(t *testing.T) (ReachableTarget, ReachableTarget) {
	t.Helper()
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	t.Cleanup(func() { SetDataRoot("data/learning") })
	body := coverageKeyHeader +
		"Spotlight\tmdworker_shared\tFont.mdimporter\tLWFN\tmemory-safety-codec\tdisasm-diff\tmdls sample\t\t\t\tmdworker_shared\t\t\t_SPFontImport_LWFN:POST-name\n" +
		"Spotlight\tmdworker_shared\tFont.mdimporter\tSuitcase\tmemory-safety-codec\tdisasm-diff\tmdls sample\t\t\t\tmdworker_shared\t\t\t_SPFontImport_Suitcase:FOND-name\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	targets := ReachableTargets()
	if len(targets) != 2 {
		t.Fatalf("targets=%d want 2", len(targets))
	}
	return targets[0], targets[1]
}

func TestScopedCoverageKeyPreservesLegacyIdentity(t *testing.T) {
	want := "memory-safety-codec|disasm-diff|Font.mdimporter|25G83"
	if got := CoverageKey("memory-safety-codec", "disasm-diff", "Font.mdimporter", "25G83"); got != want {
		t.Fatalf("legacy key=%q want %q", got, want)
	}
	if got := ScopedCoverageKey("memory-safety-codec", "disasm-diff", "Font.mdimporter", "25G83", "leaf-a"); got != want+"|leaf-a" {
		t.Fatalf("scoped key=%q want %q", got, want+"|leaf-a")
	}
}

func TestCoverageCellsSeparateSiblingCoverageKeys(t *testing.T) {
	first, second := installCoverageKeyTargets(t)
	for _, target := range []ReachableTarget{first, second} {
		if !RecordCoverageScoped(target.Class, target.Method, "Font.mdimporter", "25G83", target.CoverageKey, "parsed", false, "", "", 10) {
			t.Fatalf("failed to record %q", target.CoverageKey)
		}
	}
	cells := loadCoverage()
	if len(cells) != 2 {
		t.Fatalf("cells=%d want 2: %+v", len(cells), cells)
	}
	for _, target := range []ReachableTarget{first, second} {
		key := ScopedCoverageKey(target.Class, target.Method, "Font.mdimporter", "25G83", target.CoverageKey)
		if cells[key].CoverageKey != target.CoverageKey {
			t.Fatalf("coverage key not persisted for %q: %+v", target.CoverageKey, cells[key])
		}
	}
}

func TestOutcomeAndCoverageRebuildDeriveCoverageKeyFromLead(t *testing.T) {
	first, _ := installCoverageKeyTargets(t)
	lead := "reachable-parser:" + hotTargetKey(first)
	RecordOutcome(AttemptResult{
		Lead: lead, Surface: "Font.mdimporter", Strategy: "leaf-audit", Outcome: "rejected",
		Class: first.Class, Method: first.Method, Location: "Font.mdimporter", Build: "25G83",
	})
	events := readAll()
	if len(events) != 1 || events[0].CoverageKey != first.CoverageKey {
		t.Fatalf("derived outcome coverage key missing: %+v", events)
	}
	if n := RebuildCoverageFromOutcomes(); n != 1 {
		t.Fatalf("rebuilt cells=%d want 1", n)
	}
	key := ScopedCoverageKey(first.Class, first.Method, "Font.mdimporter", "25G83", first.CoverageKey)
	if cell := loadCoverage()[key]; cell.CoverageKey != first.CoverageKey {
		t.Fatalf("rebuilt coverage key missing: %+v", cell)
	}
}

func TestTypedSiblingIdentityNeverMatches(t *testing.T) {
	first, second := installCoverageKeyTargets(t)
	cell := CoverageCell{Class: first.Class, Method: first.Method, Location: "Font.mdimporter", CoverageKey: first.CoverageKey}
	event := OutcomeEvent{Class: first.Class, Method: first.Method, Surface: "Font.mdimporter", CoverageKey: first.CoverageKey}
	budget := LeadBudgetBlock{Surface: "Font.mdimporter", CoverageKey: first.CoverageKey}
	if !targetMatchesCell(first, cell) || !targetMatchesEvent(first, event) || !targetMatchesBudget(first, budget) {
		t.Fatal("exact typed identity did not match")
	}
	if targetMatchesCell(second, cell) || targetMatchesEvent(second, event) || targetMatchesBudget(second, budget) {
		t.Fatal("typed sibling identity matched")
	}
}

func TestLeadBudgetBlocksSeparateSiblingCoverageKeys(t *testing.T) {
	first, second := installCoverageKeyTargets(t)
	for _, target := range []ReachableTarget{first, second} {
		for i := 0; i < 2; i++ {
			RecordOutcome(AttemptResult{
				Lead: "reachable-parser:" + hotTargetKey(target), Surface: "Font.mdimporter", Strategy: "same-audit",
				Outcome: "rejected", Class: target.Class, Method: target.Method, Location: "Font.mdimporter",
				Build: "25G83", Note: "descriptor bound rejects malformed count",
			})
		}
	}
	blocks := LeadBudgetBlocks(0)
	if len(blocks) != 2 {
		t.Fatalf("blocks=%d want 2: %+v", len(blocks), blocks)
	}
	seen := map[string]int{}
	for _, block := range blocks {
		seen[block.CoverageKey] = block.Count
	}
	if seen[first.CoverageKey] != 2 || seen[second.CoverageKey] != 2 {
		t.Fatalf("sibling budgets merged: %+v", blocks)
	}
	if block, ok := LeadBudgetBlockedScoped("Font.mdimporter", "same-audit", first.Class, first.Method, "Font.mdimporter", first.CoverageKey); !ok || block.CoverageKey != first.CoverageKey {
		t.Fatalf("exact scoped budget missing: %+v ok=%v", block, ok)
	}
	if _, ok := LeadBudgetBlockedScoped("Font.mdimporter", "same-audit", first.Class, first.Method, "Font.mdimporter", "unseen-sibling"); ok {
		t.Fatal("unseen sibling coverage key inherited a budget block")
	}
}

func TestReachableTargetStandingProtectionRequiresExactLeafIdentity(t *testing.T) {
	first, second := installCoverageKeyTargets(t)
	writeStandingProtectionLedgerForTest(t, filepath.Join(filepath.Dir(root()), "submitted_surfaces.json"), "submitted-surfaces", "font mdimporter")
	if IsStandingProtectedReachableTarget(first) || IsStandingProtectedReachableTarget(second) {
		t.Fatal("broad importer token suppressed sibling parser leaves")
	}
	writeStandingProtectionLedgerForTest(t, filepath.Join(filepath.Dir(root()), "submitted_surfaces.json"), "submitted-surfaces", first.CoverageKey)
	if !IsStandingProtectedReachableTarget(first) {
		t.Fatal("exact parser-leaf identity was not protected")
	}
	if IsStandingProtectedReachableTarget(second) {
		t.Fatal("exact parser-leaf identity suppressed sibling leaf")
	}
}

// Regression (2026-10-16, 26A434): the provisionprofile QuickLook preview row
// scores method=llm-directed-parser-triage while hunters record concrete methods
// (runtime-trace, static-audit, structure-preserving-fuzz) under the same typed
// coverage_key. Method-exact matching counted 15 current-build cells as zero and
// re-leased the row as "uncovered current build" every cycle.
func TestExactCoverageKeyMatchesAcrossConcreteMethods(t *testing.T) {
	first, second := installCoverageKeyTargets(t)
	cell := CoverageCell{Class: first.Class, Method: "runtime-trace", Location: "Font.mdimporter", CoverageKey: first.CoverageKey}
	event := OutcomeEvent{Class: first.Class, Method: "runtime-trace", Surface: "Font.mdimporter", CoverageKey: first.CoverageKey}
	if first.Method == "runtime-trace" {
		t.Fatal("fixture must use a different synthetic method")
	}
	if !targetMatchesCell(first, cell) || !targetMatchesEvent(first, event) {
		t.Fatal("exact coverage_key attempt under a concrete method must count against the cell")
	}
	// Opposite edges: sibling coverage key and different bug class stay fresh.
	if targetMatchesCell(second, cell) || targetMatchesEvent(second, event) {
		t.Fatal("concrete-method attempt on a sibling coverage_key must not match")
	}
	otherClass := cell
	otherClass.Class = first.Class + "-other"
	otherEvent := event
	otherEvent.Class = otherClass.Class
	if targetMatchesCell(first, otherClass) || targetMatchesEvent(first, otherEvent) {
		t.Fatal("different bug class on the same coverage_key must stay uncovered")
	}
	// Legacy rows without typed coverage keys keep method-exact fuzzy matching.
	legacy := first
	legacy.CoverageKey = ""
	legacyCell := cell
	legacyCell.CoverageKey = ""
	if targetMatchesCell(legacy, legacyCell) {
		t.Fatal("legacy fuzzy match must still require method equality")
	}
}

func TestReachableTargetStandingProtectionMatchesParserNameWithoutCoverageKey(t *testing.T) {
	installCoverageKeyTargets(t)
	writeStandingProtectionLedgerForTest(t, filepath.Join(filepath.Dir(root()), "submitted_surfaces.json"), "submitted-surfaces", "keyboardservices textreplacement")
	hit := ReachableTarget{Boundary: "XPC privileged sink", Process: "launchd service", Parser: "KeyboardServices TextReplacement", Format: "xpc/spoof"}
	if !IsStandingProtectedReachableTarget(hit) {
		t.Fatal("submitted parser name did not protect coverage-key-less row")
	}
	sibling := ReachableTarget{Boundary: "XPC privileged sink", Process: "launchd service", Parser: "KeyboardServices Other", Format: "xpc/spoof"}
	if IsStandingProtectedReachableTarget(sibling) {
		t.Fatal("sibling parser name was suppressed")
	}
}
