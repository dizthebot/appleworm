package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// The autonomous yield queue must stop re-serving two kinds of dead weight, measured on the runtime
// host: 81 leads parked on a persistent external blocker that burned 4,582 zero-progress re-lease
// attempts, and 15 walled leads with no next mutation that kept being served. The ledger keys every
// escalation by the LOWER-CASED lead while queue rows keep the hunter's spelling, so the lookup must
// fold case or a mixed-case row for a blocked lead sails straight past the gate.

func withEscalationLedger(t *testing.T, rows map[string]learning.Escalation) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "data", "learning")
	learning.SetDataRoot(root)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	t.Setenv(learning.EscalationParkAfterEnv, "")
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "escalations.json"), string(body))
}

func parkedEscalation(lead, subtype string, attempts int) learning.Escalation {
	return learning.Escalation{
		LeadKey: lead, Surface: "QL", Stage: learning.StagePrimitive, Status: learning.StatusOpen, Evidence: "e",
		PreTargetBlocked: true, PreTargetBlockedSet: true, ResourceBlockerSubtype: subtype,
		Attempts: attempts, AttemptsSinceProgress: attempts, LastAttemptUnix: time.Now().Unix() - 3600, OpenedUnix: 1,
	}
}

func wallEscalation(lead, wallReason, nextMutation string) learning.Escalation {
	return learning.Escalation{
		LeadKey: lead, Surface: "QL", Stage: learning.StagePrimitive, Status: learning.StatusWalled, Evidence: "e",
		WallReason: wallReason, NextMutation: nextMutation, LastAttemptUnix: time.Now().Unix() - 86400,
	}
}

func servedKeys(items []yieldNextItem) map[string]bool {
	out := map[string]bool{}
	for _, it := range items {
		out[it.Kind+"|"+it.LeadKey] = true
	}
	return out
}

func TestFilterAutonomousBlockedProducerRowsWithholdsMixedCaseParkedAndBlockedLeads(t *testing.T) {
	withEscalationLedger(t, map[string]learning.Escalation{
		"appleraid-var2.8192-live-consumer": parkedEscalation("appleraid-var2.8192-live-consumer", "consumer-absent", 41),
		"screensharingd-rsa-25g72":          parkedEscalation("screensharingd-rsa-25g72", "gui-session", 3), // young: hard-blocked, not yet parked
		"yield:thunderbolt_xdomain_25g76":   parkedEscalation("yield:thunderbolt_xdomain_25g76", "tart-vm", 30),
		// Overridable stale cooldown only: no typed blocker, so it is NOT withheld.
		"cooling-lead": {LeadKey: "cooling-lead", Surface: "QL", Stage: learning.StagePrimitive, Status: learning.StatusOpen, Evidence: "e",
			Attempts: 134, AttemptsSinceProgress: 134, LastAttemptUnix: time.Now().Unix() - 3600},
	})
	items := []yieldNextItem{
		{Kind: "high-reward-lead", Priority: 190, LeadKey: "AppleRAID-var2.8192-live-consumer", NextCommand: "x"},
		{Kind: "high-reward-lead", Priority: 189, LeadKey: "screensharingd-rsa-25G72", NextCommand: "x"},
		{Kind: "high-reward-lead", Priority: 188, LeadKey: "thunderbolt_xdomain_25G76", LeaseKey: "yield:thunderbolt_xdomain_25G76", NextCommand: "x"},
		{Kind: "blocker-unlock", Priority: 187, LeadKey: "AppleRAID-var2.8192-live-consumer", NextCommand: "x"},
		{Kind: "high-reward-lead", Priority: 186, LeadKey: "Cooling-Lead", NextCommand: "x"},
		{Kind: "high-reward-lead", Priority: 185, LeadKey: "Fresh-Lead-25G83", NextCommand: "x"},
	}
	served := servedKeys(filterAutonomousBlockedProducerRows(items))
	for _, gone := range []string{
		"high-reward-lead|AppleRAID-var2.8192-live-consumer",
		"high-reward-lead|screensharingd-rsa-25G72",
		"high-reward-lead|thunderbolt_xdomain_25G76",
	} {
		if served[gone] {
			t.Fatalf("%s: a mixed-case row for a parked/blocked lead must be withheld; served=%v", gone, served)
		}
	}
	for _, kept := range []string{
		"blocker-unlock|AppleRAID-var2.8192-live-consumer", // the way OUT of a park stays admitted
		"high-reward-lead|Cooling-Lead",                    // overridable cooldown is not a typed blocker
		"high-reward-lead|Fresh-Lead-25G83",                // unrelated lead
	} {
		if !served[kept] {
			t.Fatalf("%s must stay served; served=%v", kept, served)
		}
	}
}

func TestFilterAutonomousBlockedProducerRowsWithholdsTerminalWallsButNotWallsWithAMutation(t *testing.T) {
	const hardWall = "hard_wall: primitive=x; flag=y; failed=z; alternate=a; root_cause=b"
	withEscalationLedger(t, map[string]learning.Escalation{
		"walled-hard":       wallEscalation("walled-hard", hardWall, ""),
		"walled-hinted":     wallEscalation("walled-hinted", hardWall, "retry with the new mediator"),
		"walled-backlog":    wallEscalation("walled-backlog", "backlog-deferred: zero attempts, never leased; queue rot, reopen if blocker clears", ""),
		"walled-quarantine": wallEscalation("walled-quarantine", "quarantined: no active confirmed finding", ""),
		// Walled WITH a hint, but also a spent zero-progress budget on a persistent blocker: the
		// park is a typed fact about the lead whatever its lifecycle status.
		"walled-parked": func() learning.Escalation {
			e := parkedEscalation("walled-parked", "gui-session", 30)
			e.Status, e.WallReason, e.NextMutation = learning.StatusWalled, hardWall, "re-enter when a GUI seat exists"
			return e
		}(),
	})
	var items []yieldNextItem
	for _, kind := range []string{"high-reward-lead", "variant-triage", "variant-diff", "known-wall", "package-upgrade", "blocker-unlock", "capability-opportunity"} {
		items = append(items, yieldNextItem{Kind: kind, Priority: 150, LeadKey: "Walled-Hard", NextCommand: "x"})
	}
	for _, lead := range []string{"walled-hinted", "walled-backlog", "walled-quarantine", "walled-parked"} {
		items = append(items, yieldNextItem{Kind: "high-reward-lead", Priority: 140, LeadKey: lead, NextCommand: "x"})
	}
	served := servedKeys(filterAutonomousBlockedProducerRows(items))
	for _, kind := range []string{"high-reward-lead", "variant-triage", "variant-diff"} {
		if served[kind+"|Walled-Hard"] {
			t.Fatalf("%s row for a walled lead with no next mutation must never be served; served=%v", kind, served)
		}
	}
	// Rows that REPORT or REPAIR a wall, and the control-plane kinds, stay admitted.
	for _, kind := range []string{"known-wall", "package-upgrade", "blocker-unlock", "capability-opportunity"} {
		if !served[kind+"|Walled-Hard"] {
			t.Fatalf("%s must stay admitted for a walled lead; served=%v", kind, served)
		}
	}
	for _, lead := range []string{"walled-hinted", "walled-backlog", "walled-quarantine"} {
		if !served["high-reward-lead|"+lead] {
			t.Fatalf("%s: a wall with a pending mutation or a loop-authored administrative park is not terminal; served=%v", lead, served)
		}
	}
	if served["high-reward-lead|walled-parked"] {
		t.Fatalf("a walled lead that also spent its zero-progress budget on a persistent blocker must be withheld; served=%v", served)
	}
}

func TestFilterAutonomousBlockedProducerRowsParkBudgetFollowsEnv(t *testing.T) {
	// An administratively-walled row is invisible to the legacy open-only hard lease block, so it
	// isolates the park decision: it is withheld exactly when its attempts reach the budget.
	adminWalled := parkedEscalation("admin-walled-park", "producer-absent", 6)
	adminWalled.Status, adminWalled.WallReason = learning.StatusWalled, "quarantined: no active confirmed finding"
	withEscalationLedger(t, map[string]learning.Escalation{"admin-walled-park": adminWalled})
	items := []yieldNextItem{{Kind: "high-reward-lead", Priority: 150, LeadKey: "Admin-Walled-Park", NextCommand: "x"}}

	if got := filterAutonomousBlockedProducerRows(items); len(got) != 1 {
		t.Fatalf("attempts_since_progress=6 is under the default budget of 20 and must be served, got %v", servedKeys(got))
	}
	t.Setenv(learning.EscalationParkAfterEnv, "6")
	if got := filterAutonomousBlockedProducerRows(items); len(got) != 0 {
		t.Fatalf("APPLEWORM_ESCALATION_PARK_AFTER=6 must park attempts_since_progress=6, got %v", servedKeys(got))
	}
}

func TestFilterAutonomousBlockedProducerRowsParkedLeadReturnsOnLeadScopedResourceDelta(t *testing.T) {
	withEscalationLedger(t, map[string]learning.Escalation{
		"seat-bound-lead": parkedEscalation("seat-bound-lead", "gui-session", 30),
	})
	items := []yieldNextItem{{Kind: "high-reward-lead", Priority: 150, LeadKey: "Seat-Bound-Lead", NextCommand: "x"}}
	if got := filterAutonomousBlockedProducerRows(items); len(got) != 0 {
		t.Fatalf("setup: the parked lead must be withheld, got %v", servedKeys(got))
	}
	// A fleet delta recorded on an unrelated lead does not release a lead past one no-progress attempt.
	learning.ApplyFeedbackEscalationResourceState(learning.FeedbackRecord{
		Unix: time.Now().Unix(), Kind: "observation", Lead: "verify-vm:macos-27.0-sipon",
		FailureSubtype: "gui-session", ResourceDelta: true,
	})
	if got := filterAutonomousBlockedProducerRows(items); len(got) != 0 {
		t.Fatalf("an unrelated fleet delta must not release the parked lead, got %v", servedKeys(got))
	}
	// Its own delta, recorded under the hunter's spelling, proves its seat exists: the park lifts.
	learning.ApplyFeedbackEscalationResourceState(learning.FeedbackRecord{
		Unix: time.Now().Unix(), Kind: "observation", Lead: "Seat-Bound-Lead",
		FailureSubtype: "gui-session", ResourceDelta: true,
	})
	if got := filterAutonomousBlockedProducerRows(items); len(got) != 1 {
		t.Fatalf("a lead-scoped resource_delta must return the parked lead to the queue, got %v", servedKeys(got))
	}
}

func TestEscalationKeyFoldingIsStableAcrossMapOrder(t *testing.T) {
	in := map[string]string{"Foo-25G72": "reason-b", "foo-25g72": "reason-a", "yield:FOO-25G72": "reason-c"}
	for i := 0; i < 50; i++ {
		got := yieldNextFoldEscalationKeys(in)
		if len(got) != 1 || got["foo-25g72"] != "reason-a" {
			t.Fatalf("run %d: folded index = %v, want one key with the lexically smallest reason", i, got)
		}
	}
}
