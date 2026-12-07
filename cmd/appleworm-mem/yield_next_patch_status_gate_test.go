package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestBuildNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"26B5101f", "26A434", true},
		{"26A434", "26B5101f", false},
		{"26A5388g", "26A434", true},
		{"26A434", "26A434", false},
		{"27A100", "26B5101f", true},
		{"garbage", "26A434", false},
		{"26A434", "", false},
	}
	for _, c := range cases {
		if got := buildNewer(c.a, c.b); got != c.want {
			t.Errorf("buildNewer(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func staleGateOpts(build, newest string) yieldNextOptions {
	return yieldNextOptions{
		outcomes: []learning.OutcomeEvent{{
			Unix: 100, Lead: "etc-ktx-oob", Outcome: "leaked", Evidence: "ev", Build: build,
		}},
		ledgersLoaded: true,
		newestBuild:   newest,
	}
}

func TestArtifactUpgradeGateBlocksStaleBuild(t *testing.T) {
	items := yieldNextFromArtifactToImpactUpgrade(staleGateOpts("26A434", "26B5101f"))
	if len(items) != 1 {
		t.Fatalf("want 1 item, got %d", len(items))
	}
	if !strings.HasPrefix(items[0].LeadKey, "capability-opportunity:verify-on-latest-before-upgrade") {
		t.Fatalf("stale artifact must route to verify-on-latest, got LeadKey=%q", items[0].LeadKey)
	}
	if items[0].Stage != "verify-on-latest" {
		t.Errorf("want Stage verify-on-latest, got %q", items[0].Stage)
	}
}

func TestArtifactUpgradeGateAdmitsFreshBuild(t *testing.T) {
	items := yieldNextFromArtifactToImpactUpgrade(staleGateOpts("26B5101f", "26B5101f"))
	if len(items) != 1 {
		t.Fatalf("want 1 item, got %d", len(items))
	}
	if !strings.Contains(items[0].LeadKey, "artifact-to-impact-upgrade") {
		t.Fatalf("fresh artifact must admit the upgrade item, got LeadKey=%q", items[0].LeadKey)
	}
}

func TestArtifactUpgradeGateFailOpenWhenNewestUnknown(t *testing.T) {
	saved := newestPresentBuildFn
	newestPresentBuildFn = func() string { return "" }
	defer func() { newestPresentBuildFn = saved }()
	items := yieldNextFromArtifactToImpactUpgrade(staleGateOpts("26A434", ""))
	if len(items) != 1 || !strings.Contains(items[0].LeadKey, "artifact-to-impact-upgrade") {
		t.Fatalf("unknown newest build must fail open to upgrade, got %+v", items)
	}
}
