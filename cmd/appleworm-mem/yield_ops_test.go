package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeviceMigrationRoutesWirelessToProximity(t *testing.T) {
	plan := deviceMigrationPlanForText("AWDL AirDrop proximity daemon crash")
	if plan.Lane != "wireless-proximity-capture-rig" {
		t.Fatalf("lane=%q, want wireless", plan.Lane)
	}
	if plan.RewardCeilingUSD != 1000000 {
		t.Fatalf("reward=%d, want 1000000", plan.RewardCeilingUSD)
	}
}

func TestDeviceMigrationSkipsIncidentalSafariBrowserRouting(t *testing.T) {
	plan := deviceMigrationPlanForText("Safari bookmark configuration path confusion")
	if plan.Lane == "browser-chain-lane" || plan.Skill == "browser-sandbox-chain" {
		t.Fatalf("plan=%+v, want no browser-chain lane for incidental Safari config text", plan)
	}
	webContent := deviceMigrationPlanForText("Safari WebContent sandbox escape through GPU broker")
	if webContent.Lane != "browser-chain-lane" || webContent.Skill != "browser-sandbox-chain" {
		t.Fatalf("webcontent plan=%+v, want browser-chain lane", webContent)
	}
}

func TestBonusMatrixSelectsProtectedSurfaces(t *testing.T) {
	jobs := bonusMatrixJobsForText("Safari WebContent attachment parser", false)
	if len(jobs) == 0 {
		t.Fatal("expected matrix jobs")
	}
	var browser bool
	for _, job := range jobs {
		if strings.Contains(job.Surface, "Safari") || strings.Contains(job.Surface, "browser") {
			browser = true
		}
	}
	if !browser {
		t.Fatalf("jobs=%+v, want browser/Safari matrix", jobs)
	}
}

func TestAnalystReviewTreatsSipDisabledReplayAsRecheckable(t *testing.T) {
	review := analystReviewForText("SIP disabled host; stock SIP-on replay required; denied baseline already recorded")
	if review.Verdict == "hold-upgrade" || review.Verdict == "reject-before-triage" {
		t.Fatalf("review=%+v, want recheckable rather than held back", review)
	}
	for _, finding := range review.Findings {
		if strings.Contains(finding, "SIP-off proof without SIP-on/default-runtime counterweight") {
			t.Fatalf("review=%+v, want SIP-off warning suppressed by stock replay path", review)
		}
	}
}

func TestAnalystReviewRecognizesSandboxDeniedDirectBaseline(t *testing.T) {
	review := analystReviewForText("SIP DISABLED host; macOS App Sandbox caller has no TCC permissions; denied direct-attach baseline and runtime artifact fs_usage.log show Distinct-victim proof: root backupd acts on attacker path; SIP-on tart-VM confirmation run csrutil=enabled")
	if review.Verdict != "red-team-passable" {
		t.Fatalf("verdict=%q risk=%d findings=%+v counter=%+v", review.Verdict, review.RiskScore, review.Findings, review.CounterCase)
	}
	for _, finding := range review.Findings {
		if strings.Contains(finding, "SIP-off proof") || strings.Contains(finding, "lacks denied baseline") {
			t.Fatalf("review=%+v, proof variants should suppress finding %q", review, finding)
		}
	}
}

func TestExploitStageScoresControlledPrimitive(t *testing.T) {
	stage := exploitStagePlanForText("distinct victim controlled write arbitrary read", "lead", timeNowForTest(), mustParseTime(t, timeNowForTest()), 3)
	if stage.Stage != "controlled-primitive" {
		t.Fatalf("stage=%q, want controlled-primitive", stage.Stage)
	}
	if stage.Score < 40 {
		t.Fatalf("score=%d, want >=40", stage.Score)
	}
}

func TestAnalystReviewRejectsStaticSameProcess(t *testing.T) {
	review := analystReviewForText("static-only same-process metadata path leak no runtime artifact")
	if review.Verdict != "reject-before-triage" {
		t.Fatalf("verdict=%q risk=%d findings=%+v", review.Verdict, review.RiskScore, review.Findings)
	}
}

func TestXcodeHarnessWritesScaffold(t *testing.T) {
	dir := t.TempDir()
	plan, err := xcodeHarnessPlanForDir(dir, "Probe", "com.appleworm.Probe", "sandbox protected bytes", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range plan.Files {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
	}
	mainBytes, err := os.ReadFile(filepath.Join(plan.Dir, "Sources", "main.m"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mainBytes), "sandbox_check_file_read_real_home") {
		t.Fatalf("main.m missing sandbox baseline: %s", mainBytes)
	}
}

func timeNowForTest() string {
	return "2026-06-30T00:00:00Z"
}

func mustParseTime(t *testing.T, raw string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestAnalystReviewHoldsSandboxProvenOnlySipOff(t *testing.T) {
	review := analystReviewForText("SIP DISABLED host; macOS App Sandbox caller has no TCC permissions; denied baseline OSLogStore system DENIED open EPERM; runtime artifact log shows sandboxed process streams system unified log foreign events from root daemons")
	if review.Verdict != "hold-upgrade" {
		t.Fatalf("verdict=%q risk=%d findings=%+v, want hold-upgrade (sandbox SIP-off needs a SIP-on tart-VM run)", review.Verdict, review.RiskScore, review.Findings)
	}
	found := false
	for _, f := range review.Findings {
		if strings.Contains(f, "verify-vm -sip-on") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a verify-vm -sip-on gate finding, got %+v", review.Findings)
	}
}

func TestContainsAnyWordStartBoundary(t *testing.T) {
	cases := []struct {
		text, needle string
		want         bool
	}{
		// Fragile short-token collisions that must NO LONGER match:
		{"the source code path", "rce", false},
		{"a possible enabled table", "ble", false},
		{"drop the property value", "rop", false},
		{"gossip disabled here", "sip disabled", false},
		{"a landscape view", "escape", false},
		{"export the transport", "port", false},
		// Legitimate matches that must STILL match (stem / word-start / phrase):
		{"the report was rejected", "reject", true},
		{"webcontent crashed hard", "crash", true},
		{"leaked secret bytes", "leak", true},
		{"remote code rce here", "rce", true},
		{"bluetooth ble radio", "ble", true},
		{"built a rop chain", "rop", true},
		{"host sip disabled today", "sip disabled", true},
		{"mach-port and task-port", "port", true},
	}
	for _, c := range cases {
		if got := containsAny(c.text, c.needle); got != c.want {
			t.Errorf("containsAny(%q, %q) = %v, want %v", c.text, c.needle, got, c.want)
		}
	}
}

func TestContainsWholeWordPrefixCollision(t *testing.T) {
	cases := []struct {
		text, needle string
		want         bool
	}{
		{"the submission package", "pac", false},
		{"a large impact and space", "pac", false},
		{"packet capture path", "pac", false},
		{"arm64e pac bypass chain", "pac", true},
		{"a jop gadget", "jop", true},
		{"jopling street", "jop", false},
	}
	for _, c := range cases {
		if got := containsWholeWord(c.text, c.needle); got != c.want {
			t.Errorf("containsWholeWord(%q, %q) = %v, want %v", c.text, c.needle, got, c.want)
		}
	}
}
