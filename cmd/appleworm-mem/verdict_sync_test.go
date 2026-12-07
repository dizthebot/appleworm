package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func writeVerdictSyncPackage(t *testing.T, base, name string, rec map[string]any) {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func verdictSyncFixture(t *testing.T) string {
	t.Helper()
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	subs := t.TempDir()
	writeVerdictSyncPackage(t, subs, "1788000000-smbfs-nextentry-oob-read", map[string]any{
		"status": "sent", "reason": "operator-set",
		"note": "Apple rejected OE9000000000071: malformed NextEntryOffset is not a security issue.",
	})
	writeVerdictSyncPackage(t, subs, "1788000001-bounty-lead", map[string]any{
		"status": "sent", "reason": "operator-set",
		"note": "bounty $50000 tier A for OE9000000000031",
	})
	writeVerdictSyncPackage(t, subs, "1785988630-no-outcome-yet", map[string]any{
		"status": "sent", "reason": "operator-set", "ticket": "OE900000000072",
		"note": "Submitted to Apple Security Bounty. Ticket/feedback ID: OE900000000072.",
	})
	return subs
}

func TestVerdictSyncCLI_PrintsHeaderAndPerTicketLines(t *testing.T) {
	subs := verdictSyncFixture(t)
	var out, errb bytes.Buffer
	if code := runVerdictSync([]string{"-dir", subs}, &out, &errb); code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errb.String())
	}
	got := out.String()
	if !strings.HasPrefix(got, "verdict sync: recorded=2 skipped=1\n") {
		t.Fatalf("header must be exactly `verdict sync: recorded=N skipped=M`, got:\n%s", got)
	}
	for _, want := range []string{
		"OE9000000000071", "rejected", "1788000000-smbfs-nextentry-oob-read",
		"OE9000000000031", "paid", "tier=A", "usd=50000",
		"1785988630-no-outcome-yet", "no-disposition",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("per-ticket output missing %q:\n%s", want, got)
		}
	}
	if n := len(learning.LoadVerdicts()); n != 2 {
		t.Fatalf("ledger rows=%d want 2", n)
	}
}

func TestVerdictSyncCLI_RerunIsIdempotent(t *testing.T) {
	subs := verdictSyncFixture(t)
	var out, errb bytes.Buffer
	if code := runVerdictSync([]string{"-dir", subs}, &out, &errb); code != 0 {
		t.Fatalf("first run exit=%d %s", code, errb.String())
	}
	out.Reset()
	if code := runVerdictSync([]string{"-dir", subs}, &out, &errb); code != 0 {
		t.Fatalf("second run exit=%d %s", code, errb.String())
	}
	if !strings.HasPrefix(out.String(), "verdict sync: recorded=0 skipped=3\n") {
		t.Fatalf("re-run must record nothing:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("re-run must say why it skipped:\n%s", out.String())
	}
	if n := len(learning.LoadVerdicts()); n != 2 {
		t.Fatalf("re-run grew the ledger to %d rows", n)
	}
}

func TestVerdictSyncCLI_DryRunPreviewsAndWritesNothing(t *testing.T) {
	subs := verdictSyncFixture(t)
	var out, errb bytes.Buffer
	if code := runVerdictSync([]string{"-dir", subs, "-dry-run"}, &out, &errb); code != 0 {
		t.Fatalf("exit=%d %s", code, errb.String())
	}
	got := out.String()
	if !strings.HasPrefix(got, "verdict sync: recorded=0 skipped=1 would-record=2 (dry-run)\n") {
		t.Fatalf("dry-run header wrong:\n%s", got)
	}
	if !strings.Contains(got, "would-record") || !strings.Contains(got, "OE9000000000071") {
		t.Fatalf("dry-run must list what it would record:\n%s", got)
	}
	if n := len(learning.LoadVerdicts()); n != 0 {
		t.Fatalf("dry-run wrote %d ledger rows", n)
	}
}

func TestVerdictSyncCLI_JSONOutput(t *testing.T) {
	subs := verdictSyncFixture(t)
	var out, errb bytes.Buffer
	if code := runVerdictSync([]string{"-dir", subs, "-json"}, &out, &errb); code != 0 {
		t.Fatalf("exit=%d %s", code, errb.String())
	}
	var res learning.VerdictSyncResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if res.Recorded != 2 || res.Skipped != 1 || res.Scanned != 3 || len(res.Rows) != 3 || res.DryRun {
		t.Fatalf("unexpected JSON result: %+v", res)
	}
}

func TestVerdictSyncCLI_BadInputExitsTwo(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	var out, errb bytes.Buffer
	if code := runVerdictSync([]string{"-dir", filepath.Join(t.TempDir(), "missing")}, &out, &errb); code != 2 {
		t.Fatalf("missing dir exit=%d want 2", code)
	}
	if !strings.Contains(errb.String(), "verdict sync") {
		t.Fatalf("missing-dir error must be attributed: %q", errb.String())
	}
	errb.Reset()
	if code := runVerdictSync([]string{"-no-such-flag"}, &out, &errb); code != 2 {
		t.Fatalf("bad flag exit=%d want 2", code)
	}
}

// `-dir` defaults to the runtime root's submissions/ directory, like every other submissions reader.
func TestVerdictSyncCLI_DefaultDirIsSubmissions(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	root := t.TempDir()
	writeVerdictSyncPackage(t, filepath.Join(root, "submissions"), "1788000090-x", map[string]any{
		"status": "sent", "note": "Apple rejected OE9000000000061",
	})
	t.Chdir(root)
	var out, errb bytes.Buffer
	if code := runVerdictSync(nil, &out, &errb); code != 0 {
		t.Fatalf("exit=%d %s", code, errb.String())
	}
	if !strings.HasPrefix(out.String(), "verdict sync: recorded=1 skipped=0\n") {
		t.Fatalf("default -dir did not read ./submissions:\n%s", out.String())
	}
}

// The subcommand is reachable through the real dispatcher, not only the helper.
func TestVerdictSyncCLI_DispatchedFromCmdVerdict(t *testing.T) {
	subs := verdictSyncFixture(t)
	out := captureStdout(t, func() { cmdVerdict([]string{"sync", "-dir", subs}) })
	if !strings.HasPrefix(out, "verdict sync: recorded=2 skipped=1\n") {
		t.Fatalf("cmdVerdict sync output:\n%s", out)
	}
	listed := captureStdout(t, func() { cmdVerdict([]string{"list"}) })
	if !strings.Contains(listed, "OE9000000000071") || !strings.Contains(listed, "APPLE TURNED DOWN") {
		t.Fatalf("synced verdicts must be visible in `verdict list` and its recall digest:\n%s", listed)
	}
}

// The doctor WARN must name the command that closes the loop once the sent-vs-recorded gap is material.
func TestPayoutLoopDetail_NamesVerdictSyncOverThreshold(t *testing.T) {
	d := payoutLoopDetail(8, 2, 29, 1, 5, 3)
	for _, want := range []string{"appleworm-mem verdict sync", "sent-without-verdict=6", "recorded=2", "8 sent package(s)"} {
		if !strings.Contains(d, want) {
			t.Fatalf("remediation missing %q: %s", want, d)
		}
	}
	if !strings.Contains(d, "appleworm-mem verdict record") {
		t.Fatalf("manual `verdict record` fallback must remain: %s", d)
	}
}

func TestPayoutLoopDetail_BelowThresholdKeepsRecordOnlyHint(t *testing.T) {
	d := payoutLoopDetail(2, 1, 10, 0, 1, 0)
	if strings.Contains(d, "verdict sync") {
		t.Fatalf("a gap below the threshold keeps the original record-only remediation: %s", d)
	}
	if !strings.Contains(d, "appleworm-mem verdict record") || !strings.Contains(d, "sent-without-verdict=1") {
		t.Fatalf("unexpected detail: %s", d)
	}
	// exactly at the threshold the sync hint appears
	if d := payoutLoopDetail(5, 2, 0, 0, 0, 0); !strings.Contains(d, "appleworm-mem verdict sync") {
		t.Fatalf("gap == threshold must name verdict sync: %s", d)
	}
	// recorded can exceed awaiting (old verdicts); the gap never goes negative
	if d := payoutLoopDetail(1, 7, 0, 0, 0, 0); !strings.Contains(d, "sent-without-verdict=0") {
		t.Fatalf("negative gap leaked: %s", d)
	}
}

// The doctor compares sent packages with DISTINCT recorded outcomes: a ticket that advanced
// pending -> accepted is one outcome, not two.
func TestPayoutLoopOpen_ComparesDistinctRecordedOutcomes(t *testing.T) {
	if payoutLoopOpen(0, 0) || payoutLoopOpen(0, 5) {
		t.Fatal("no sent packages => loop is not open")
	}
	if !payoutLoopOpen(3, 2) || payoutLoopOpen(3, 3) || payoutLoopOpen(3, 4) {
		t.Fatal("open only while sent packages outnumber recorded outcomes")
	}
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	learning.RecordVerdict(learning.AppleVerdict{Unix: 100, Ticket: "OE9000000000057", Surface: "a", Status: "pending"})
	learning.RecordVerdict(learning.AppleVerdict{Unix: 200, Ticket: "OE9000000000057", Surface: "a", Status: "accepted", Tier: "C"})
	if raw, distinct := len(learning.LoadVerdicts()), learning.DistinctVerdictCount(); raw != 2 || distinct != 1 {
		t.Fatalf("fixture: raw=%d distinct=%d want 2/1", raw, distinct)
	}
	if !payoutLoopOpen(2, learning.DistinctVerdictCount()) {
		t.Fatal("2 sent packages vs 1 distinct recorded outcome must read as open (raw rows would mask it)")
	}
}

// Lead-EV regression: a realized paid verdict in a class must change that class's lead EV through the
// production path (rankBountyLeads -> bountyRankForCueWithHistory), by exactly VerdictRealizedFactor, and
// must not move another class. Promote-only: the multiplier is never below 1.
func TestRankBountyLeadsPaidVerdictRaisesClassEV(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	rewards := &appleBountyRewards{Rewards: []appleBountyReward{
		{ID: "kernel", MaxRewardUSD: 1000000, MatchAny: []string{"kernel"}},
		{ID: "services", MaxRewardUSD: 100000, MatchAny: []string{"service"}},
	}}
	kernel := intelligence.ResearchIntelCue{ID: "kernel-a", Title: "Kernel A", Component: "Kernel", BugClass: "kernel-memory-corruption"}
	svc := intelligence.ResearchIntelCue{ID: "svc-b", Title: "Svc B", Component: "Apple service", BugClass: "sandbox-escape"}
	cues := []intelligence.ResearchIntelCue{kernel, svc}
	ev := func() map[string]float64 {
		out := map[string]float64{}
		for _, r := range rankBountyLeads(cues, rewards, nil, 0, 0) {
			out[r.CueID] = r.ExpectedValue
		}
		return out
	}
	kernelClass, svcClass := bountyClassForCue(kernel), bountyClassForCue(svc)
	if kernelClass == svcClass {
		t.Fatalf("fixture needs two classes, both are %q", kernelClass)
	}
	before := ev()
	if before["kernel-a"] <= 0 || before["svc-b"] <= 0 {
		t.Fatalf("fixture cues must rank: %v", before)
	}
	learning.RecordVerdict(learning.AppleVerdict{Ticket: "OE9000000000064", Surface: "kernel lead", Class: kernelClass, Status: "paid", Tier: "A", USD: 50000})
	after := ev()
	factor := learning.VerdictRealizedFactor(kernelClass)
	if factor <= 1.0 || factor > 1.6+1e-9 {
		t.Fatalf("paid tier-A verdict factor=%v, want in (1.0, 1.6]", factor)
	}
	if got, want := after["kernel-a"]/before["kernel-a"], factor; math.Abs(got-want) > 1e-9 {
		t.Fatalf("paid verdict must scale its class's lead EV by VerdictRealizedFactor: got x%.6f want x%.6f (before=%v after=%v)", got, want, before, after)
	}
	if after["svc-b"] != before["svc-b"] {
		t.Fatalf("a paid verdict in %s must not move %s: before=%v after=%v", kernelClass, svcClass, before, after)
	}
	// a rejection in the other class never lowers its EV (promote-only design)
	learning.RecordVerdict(learning.AppleVerdict{Ticket: "OE9000000000065", Surface: "svc lead", Class: svcClass, Status: "rejected"})
	if got := ev()["svc-b"]; got < before["svc-b"]-1e-9 {
		t.Fatalf("a rejection must never demote a class: %v -> %v", before["svc-b"], got)
	}
}
