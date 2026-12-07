package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func writeCriticalOutputHoldFixture(t *testing.T, dir, owner, blocker, next string, updated time.Time) {
	t.Helper()
	updated = updated.UTC()
	writeTestFile(t, filepath.Join(dir, packageStatusJSONFilename), fmt.Sprintf(
		"{\"status\":\"hold\",\"owner\":%q,\"blocker_class\":%q,\"next_action\":%q,\"reason\":\"test-fixture\",\"updated_unix\":%d,\"updated_at\":%q}\n",
		owner, blocker, next, updated.Unix(), updated.Format(time.RFC3339),
	))
}

func coolCriticalOutputTargetFixture(t *testing.T, dir string) {
	t.Helper()
	key := criticalOutputTargetLeadKey(dir)
	info, err := learning.LeadWorkspaceForKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, info.ManifestPath, `{"version":1,"lead_key":"`+key+`","status":"open","last_outcome":"hold","consecutive_no_progress_holds":2}`+"\n")
}

func setupCriticalOutputTargetFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	learning.SetLeadWorkRoot("work/leads")
	t.Cleanup(func() { learning.SetLeadWorkRoot("work/leads") })
	root := "submissions"
	writePackageStatusFixtureAt(t, filepath.Join(root, "1780000000-last-sent"), "sent", time.Now().Add(-20*24*time.Hour))
	return root
}

func TestYieldNextCriticalOutputStaleTargetsStalestAutonomousHold(t *testing.T) {
	root := setupCriticalOutputTargetFixture(t)
	now := time.Now()
	convertible := filepath.Join(root, "1780000100-chain-only-hold")
	writeCriticalOutputHoldFixture(t, convertible, "autonomous", "chain-only", "prove distinct victim delivery", now.Add(-12*24*time.Hour))
	writeCriticalOutputHoldFixture(t, filepath.Join(root, "1780000200-operator-hold"), "operator", "external-admission", "complete GUI login", now.Add(-30*24*time.Hour))
	writeCriticalOutputHoldFixture(t, filepath.Join(root, "1780000300-suppress-hold"), "autonomous", "analyst-reject", "suppress", now.Add(-40*24*time.Hour))
	writeCriticalOutputHoldFixture(t, filepath.Join(root, "1780000400-retry-later-hold"), "autonomous", "target-flag", "retry-later", now.Add(-35*24*time.Hour))
	writeCriticalOutputHoldFixture(t, filepath.Join(root, "1780000500-active-hold"), "autonomous", "no-distinct-victim", "convert", now.Add(-2*time.Hour))

	items := yieldNextFromCriticalOutputStale(yieldNextOptions{PackageRoot: root})
	if len(items) != 1 {
		t.Fatalf("want one targeted critical-output row, got %+v", items)
	}
	got := items[0]
	if got.LeadKey != criticalOutputTargetLeadKey(convertible) || got.PackageDir != convertible {
		t.Fatalf("critical-output row targeted %q/%q, want stalest autonomous hold %q", got.LeadKey, got.PackageDir, convertible)
	}
	if !strings.Contains(got.NextCommand, "-action-type verify") || !strings.Contains(got.NextCommand, convertible) {
		t.Fatalf("targeted row lacks a package-scoped verify action: %q", got.NextCommand)
	}
	if !strings.Contains(got.Why, "chain-only") || !strings.Contains(got.Why, "prove distinct victim delivery") {
		t.Fatalf("targeted row does not carry the hold's typed blocker and next action: %q", got.Why)
	}
	if got.Priority != criticalOutputStaleMaxPriority || !yieldNextCriticalOutputStaleFrontWork(got) {
		t.Fatalf("targeted row lost the overdue front-work routing: %+v", got)
	}
}

func TestYieldNextCriticalOutputStaleRotatesPastCooledTargets(t *testing.T) {
	root := setupCriticalOutputTargetFixture(t)
	now := time.Now()
	stalest := filepath.Join(root, "1780000100-stalest-hold")
	next := filepath.Join(root, "1780000200-next-hold")
	writeCriticalOutputHoldFixture(t, stalest, "autonomous", "chain-only", "prove controlled read", now.Add(-15*24*time.Hour))
	writeCriticalOutputHoldFixture(t, next, "", "", "", now.Add(-10*24*time.Hour))

	coolCriticalOutputTargetFixture(t, stalest)
	items := yieldNextFromCriticalOutputStale(yieldNextOptions{PackageRoot: root})
	if len(items) != 1 || items[0].LeadKey != criticalOutputTargetLeadKey(next) {
		t.Fatalf("cooled stalest hold was not rotated past: %+v", items)
	}
	if !strings.Contains(items[0].Why, "unclassified") {
		t.Fatalf("hold without a typed blocker should be routed as unclassified: %q", items[0].Why)
	}

	coolCriticalOutputTargetFixture(t, next)
	items = yieldNextFromCriticalOutputStale(yieldNextOptions{PackageRoot: root})
	if len(items) != 1 || items[0].LeadKey != criticalOutputStaleLeadKey || items[0].PackageDir != "" {
		t.Fatalf("with every hold cooled the generic critical-output row should remain: %+v", items)
	}
}
