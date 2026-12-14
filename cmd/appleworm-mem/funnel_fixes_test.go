package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

// Measured funnel, M2 ledger 2026-07-31 (7.6 days, 6881 observations):
//   artifact outcomes 52/6881 = 0.76%; all 6 banked findings kind=leak, 0 crashes, 0 flags
//   escalation open 511 -> primitive 506 / artifact 5; captured 0; attempts==0 on 221 of 511
//   transient-infra 35.2% -- largest single failure class, with tart run cap hardcoded to 1

// The bandit must stop being paid more for a cheap leak than for advancing a lead a stage.
func TestRewardsFavourConversionOverCheapLeaks(t *testing.T) {
	if learning.RewardLeak >= learning.RewardNovelCrash {
		t.Errorf("a leak (one cycle: run it, capture bytes) must pay LESS than a novel memory-safety crash; leak=%v crash=%v",
			learning.RewardLeak, learning.RewardNovelCrash)
	}
	if learning.RewardConverted < learning.RewardLeak {
		t.Errorf("conversion is the scarce step (506 primitives, 0 captured) and must pay at least a leak; converted=%v leak=%v",
			learning.RewardConverted, learning.RewardLeak)
	}
	// DECISION 2026-10-22 (miswiring, not an invariant): this used to assert "a captured Target Flag must
	// remain the top arm". The realized Apple ledger (32 dispositions) holds 0 accepted / 2 rejected Target
	// Flag submissions, and every realized A/B/C/D win is a crash, leak, conversion, sandbox or TCC result,
	// so paying the flag 60% above a novel crash steered the bandit at the most-rejected artifact class.
	// An unproven flag now pays BELOW a novel crash and a conversion, but stays positive (it is still a
	// validated Gate-0 artifact); only a realized flag accept restores the old top tier.
	if learning.RewardTargetFlag >= learning.RewardNovelCrash || learning.RewardTargetFlag >= learning.RewardConverted {
		t.Errorf("an unproven Target Flag must pay below a novel crash and a conversion; flag=%v crash=%v converted=%v",
			learning.RewardTargetFlag, learning.RewardNovelCrash, learning.RewardConverted)
	}
	if learning.RewardTargetFlag <= 0 {
		t.Errorf("a validated flag capture is still a Gate-0 artifact and must stay positive, got %v", learning.RewardTargetFlag)
	}
	if learning.RewardTargetFlagProven <= learning.RewardNovelCrash {
		t.Errorf("an Apple-accepted flag must restore the top arm; proven=%v crash=%v",
			learning.RewardTargetFlagProven, learning.RewardNovelCrash)
	}
	if learning.RewardLeak <= 0 {
		t.Errorf("a leak is still a Gate-0 artifact and must stay positive, got %v", learning.RewardLeak)
	}
}

// Reward() must reflect that ordering end to end, not just the constants.
func TestRewardOrderingEndToEnd(t *testing.T) {
	leak := learning.Reward(learning.AttemptResult{Outcome: "leaked", Novel: true})
	crash := learning.Reward(learning.AttemptResult{Outcome: "crashed", Novel: true})
	conv := learning.Reward(learning.AttemptResult{Outcome: "crashed", Converted: true})
	if !(leak < crash) {
		t.Errorf("novel leak %v must score below novel crash %v", leak, crash)
	}
	if conv < leak {
		t.Errorf("a converted lead %v must score at least a novel leak %v", conv, leak)
	}
}

// The VM cap must stay 1 by default: concurrent tart base access caused ~57% of all verify-vm
// failures historically (utimes EPERM on clone), and the fleet-full errors measured on 2026-07-31
// were a leaked slot from a timed-out VM, not capacity pressure. Opt-in per host via env only.
func TestVerifyVMCapStaysSerialByDefault(t *testing.T) {
	// Hermetic: assert the built-in default, not the repo's tuned tart.max_concurrent.
	t.Setenv(labresources.EnvConfigPath, filepath.Join(t.TempDir(), "absent.yaml"))
	t.Setenv("APPLEWORM_TART_MAX_RUNNING", "")
	t.Setenv("APPLEWORM_VERIFY_VM_MAX_CONCURRENT", "")
	if got := verifyVMMaxConcurrent(); got != 1 {
		t.Errorf("default cap = %d, want 1 (concurrent tart base access is the documented failure)", got)
	}
	t.Setenv("APPLEWORM_VERIFY_VM_MAX_CONCURRENT", "2")
	if got := verifyVMMaxConcurrent(); got != 2 {
		t.Errorf("explicit opt-in must be honoured, got %d", got)
	}
}

// Discovery freezes only when a large queue is mostly untouched, and never blocks conversion lanes.
func TestDiscoveryBacklogGate(t *testing.T) {
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-1 * time.Hour)
	stale := now.Add(-49 * time.Hour)

	mk := func(open, unattempted int, opened time.Time) []learning.Escalation {
		rows := make([]learning.Escalation, 0, open)
		for i := 0; i < open; i++ {
			a := 1
			if i < unattempted {
				a = 0
			}
			rows = append(rows, learning.Escalation{LeadKey: "lead", Attempts: a, OpenedUnix: opened.Unix()})
		}
		return rows
	}

	// The live shape: 221/511 untouched and fresh, captured 0 -> freeze.
	live := DiscoveryBacklogFromEscalations(mk(511, 221, fresh), 0, now)
	frozen, why := DiscoveryFrozen(live)
	if !frozen {
		t.Fatalf("live backlog (221/511 fresh unattempted) must freeze discovery")
	}
	if why == "" {
		t.Error("freeze must explain itself")
	}
	if live.StaleUnattempted != 0 {
		t.Errorf("all live rows are fresh, stale count = %d", live.StaleUnattempted)
	}

	// A healthy queue must NOT freeze.
	healthy := DiscoveryBacklogFromEscalations(mk(511, 20, fresh), 3, now)
	if f, _ := DiscoveryFrozen(healthy); f {
		t.Error("a mostly-worked queue must not freeze discovery")
	}
	// A small queue must not freeze even if proportionally untouched -- the ratio is meaningless.
	small := DiscoveryBacklogFromEscalations(mk(10, 9, fresh), 0, now)
	if f, _ := DiscoveryFrozen(small); f {
		t.Error("a small queue must not freeze discovery")
	}

	// Stale zero-attempt rows are rot, not real backlog: they must not keep discovery frozen.
	// 369 unattempted of which 210 are stale => effective 159/709 = 22% (below freeze threshold).
	rot := DiscoveryBacklogFromEscalations(append(mk(499, 159, fresh), mk(210, 210, stale)...), 0, now)
	if f, why := DiscoveryFrozen(rot); f {
		t.Errorf("stale zero-attempt rows must not freeze discovery, but got: %s", why)
	}
	if rot.StaleUnattempted != 210 {
		t.Errorf("expected 210 stale unattempted rows, got %d", rot.StaleUnattempted)
	}

	// Only SPECULATIVE lead-minting lanes are suppressed; conversion/packaging/approved-scout must run.
	for _, k := range []string{"lead-brainstorm", "brainstorm", "chain-synthesis", "hardware-synthesis"} {
		if !SuppressDiscoveryKind(k, true) {
			t.Errorf("speculative discovery kind %q must be suppressed while frozen", k)
		}
	}
	// new-surface-scout is a PRE-VETTED (human-approved/operator-seeded, priority>=90) neglected-surface
	// deep-hunt target, NOT speculative churn — it must flow even while frozen (conversion-deadlock fix
	// 2026-10-23), else the hunter is starved of every neglected surface while the backlog is undrainable.
	for _, k := range []string{"chain-upgrade", "package-upgrade", "variant-diff", "finding-audit",
		"high-reward-lead", "blocker-unlock", "conversion-pressure", "new-surface-scout"} {
		if SuppressDiscoveryKind(k, true) {
			t.Errorf("conversion/packaging/approved-scout lane %q must NEVER be suppressed", k)
		}
	}
	// Nothing is suppressed when not frozen.
	if SuppressDiscoveryKind("lead-brainstorm", false) {
		t.Error("nothing may be suppressed when discovery is not frozen")
	}
}
