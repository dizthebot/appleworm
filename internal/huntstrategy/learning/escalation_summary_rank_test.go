package learning

import (
	"strings"
	"testing"
	"time"
)

// makeStaleEscalation drives a lead past staleAttemptThreshold and back-dates its last attempt so it
// is out of the stuck-lead cooldown (i.e. it is still an eligible re-probe, just not fresh work).
func makeStaleEscalation(t *testing.T, lead string, attemptsPastThreshold int) {
	t.Helper()
	for i := 0; i <= staleAttemptThreshold+attemptsPastThreshold; i++ {
		bumpAttempt(lead)
	}
	withEscalationLock(func() {
		m := readEscalations()
		e := m[lead]
		e.LastAttemptUnix = time.Now().Unix() - staleReattemptCooldownCapSec - 3600
		m[lead] = e
		writeEscalations(m)
	})
}

// TestEscalationSummaryRanksFreshAheadOfStale is the exact failure repro: before the shared ranking
// contract the recall block ordered rows by OpenedUnix, so a freshly opened STUCK lead printed above
// a genuinely fresh one and the "resume depth-first" mandate pointed the model at rot.
func TestEscalationSummaryRanksFreshAheadOfStale(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	OpenEscalation("fresh-lead", "fuzz:exr", "0x1", "/tmp/a.ips")
	OpenEscalation("stuck-lead", "fuzz:heif", "0x2", "/tmp/b.ips") // opened LAST -> old ordering put it first
	makeStaleEscalation(t, "stuck-lead", 4)

	s := EscalationSummary()
	freshIdx, staleIdx := strings.Index(s, "fresh-lead"), strings.Index(s, "stuck-lead")
	if freshIdx < 0 || staleIdx < 0 {
		t.Fatalf("both rows must stay visible; summary=%q", s)
	}
	if freshIdx > staleIdx {
		t.Fatalf("fresh lead must be ranked above the stale one:\n%s", s)
	}
	if !strings.Contains(s, "stuck-lead — surface=fuzz:heif stale=asp") {
		t.Fatalf("stale row must be labelled as a backoff re-probe:\n%s", s)
	}
	if strings.Contains(s[:staleIdx], "stale=asp") {
		t.Fatalf("fresh row must NOT be labelled stale:\n%s", s)
	}
}

// TestEscalationSummaryMatchesSchedulerPick is the anti-divergence check: whatever lead the prompt
// names first must be the lead NextEscalation would actually lease.
func TestEscalationSummaryMatchesSchedulerPick(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	OpenEscalation("artifact-lead", "s1", "0x1", "/tmp/a.ips")
	OpenEscalation("control-lead", "s2", "0x2", "/tmp/b.ips")
	AdvanceEscalation("control-lead", "") // -> control stage, outranks artifact
	OpenEscalation("stuck-lead", "s3", "0x3", "/tmp/c.ips")
	makeStaleEscalation(t, "stuck-lead", 2)

	s := EscalationSummary()
	first := ""
	for _, line := range strings.Split(strings.TrimSpace(s), "\n")[1:] {
		if f := strings.TrimSpace(line); f != "" {
			first = f
			break
		}
	}
	picked, ok := NextEscalation("w1", 60)
	if !ok {
		t.Fatalf("scheduler picked nothing; summary=%s", s)
	}
	if !strings.Contains(first, picked.LeadKey) {
		t.Fatalf("prompt head %q disagrees with scheduler pick %q:\n%s", first, picked.LeadKey, s)
	}
}

// TestEscalationSummaryDedupesYieldAliasRows proves the recall block collapses yield:X / X to one row,
// exactly as the scheduler's alias dedup already did. The live ledger printed 4 such duplicate pairs.
func TestEscalationSummaryDedupesYieldAliasRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	OpenEscalation("browser-chain-lane", "WebKit", "0x1", "/tmp/a.ips")
	OpenEscalation("yield:browser-chain-lane", "WebKit", "0x1", "/tmp/a.ips")

	s := EscalationSummary()
	if n := strings.Count(s, "browser-chain-lane"); n != 1 {
		t.Fatalf("alias pair must collapse to one row, got %d:\n%s", n, s)
	}
}

// TestEscalationSummaryBoundsStaleRowsWithoutSilentTruncation is the must-still-report edge: the cap
// bounds the block, but the withheld count and the listing command are always printed, and every
// fresh row survives the cap.
func TestEscalationSummaryBoundsStaleRowsWithoutSilentTruncation(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	for _, lead := range []string{"stale-a", "stale-b", "stale-c", "stale-d", "stale-e", "stale-f", "stale-g"} {
		OpenEscalation(lead, "s:"+lead, "0x1", "/tmp/"+lead+".ips")
		makeStaleEscalation(t, lead, 1)
	}
	OpenEscalation("fresh-lead", "s:fresh", "0x9", "/tmp/fresh.ips")

	s := EscalationSummary()
	if got := strings.Count(s, "stale=asp"); got != escalationSummaryStaleCap {
		t.Fatalf("want %d stale rows shown, got %d:\n%s", escalationSummaryStaleCap, got, s)
	}
	if !strings.Contains(s, "(+2 more stale escalation row(s) withheld") {
		t.Fatalf("withheld stale rows must be counted, never silently dropped:\n%s", s)
	}
	if !strings.Contains(s, "fresh-lead") {
		t.Fatalf("the stale cap must never displace a fresh row:\n%s", s)
	}
}

// TestEscalationSummaryEmptyWhenNothingEligible is the opposite edge: no eligible rows means no block,
// so the hunter is not falsely told a depth-first mandate is in force.
func TestEscalationSummaryEmptyWhenNothingEligible(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	if s := EscalationSummary(); s != "" {
		t.Fatalf("empty queue must emit no block, got %q", s)
	}
}
