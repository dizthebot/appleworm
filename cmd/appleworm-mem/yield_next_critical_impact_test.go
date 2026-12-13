package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func ciRow(lead, kind string, prio int, class learning.ImpactClass, stage string) yieldNextItem {
	return yieldNextItem{Kind: kind, LeadKey: lead, Priority: prio, ImpactClass: string(class), Stage: stage}
}

func ciIdle() criticalImpactGates {
	return criticalImpactGates{Now: time.Now().Unix()}
}

func ciFiller(n int) []yieldNextItem {
	out := make([]yieldNextItem, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ciRow(fmt.Sprintf("filler-%d", i), "variant-diff", 200-i, "", ""))
	}
	return out
}

func TestReserveCriticalImpactSlotsPromotesTopTierIntoWindow(t *testing.T) {
	items := ciFiller(40)
	items = append(items,
		ciRow("kern-boundary", "finishing-lane", 50, learning.ImpactKernelLPE, string(learning.StageBoundary)),
		ciRow("kern-prim", "finishing-lane", 40, learning.ImpactKernelLPE, string(learning.StagePrimitive)),
		ciRow("tcc-art", "high-reward-lead", 90, learning.ImpactTCCBypass, string(learning.StageArtifact)),
		ciRow("unknown-low", "high-reward-lead", 10, "", ""),
	)
	out := reserveCriticalImpactSlots(items, 40, 25, ciIdle())
	if len(out) != len(items) {
		t.Fatalf("reservation must reorder, never drop: %d != %d", len(out), len(items))
	}
	crit := 0
	for _, it := range out[:40] {
		if learning.ImpactClass(it.ImpactClass).Critical() {
			crit++
			if !it.CriticalReserved {
				t.Fatalf("promoted row %s must carry the typed critical_reserved marker", it.LeadKey)
			}
		}
	}
	if crit != 3 {
		t.Fatalf("all 3 eligible critical rows must be served (<=10 slots), got %d", crit)
	}
	pos := map[string]int{}
	for i, it := range out {
		pos[it.LeadKey] = i
	}
	if !(pos["tcc-art"] < pos["kern-prim"] && pos["kern-prim"] < pos["kern-boundary"]) {
		// stage first (artifact > primitive > boundary), then priority
		t.Fatalf("stage order violated: %v", pos)
	}
	if pos["unknown-low"] < 40 {
		t.Fatalf("an unknown-class row must not be promoted, pos=%d", pos["unknown-low"])
	}
}

func TestReserveCriticalImpactSlotsReturnsUnusedSlotsToNormalLanes(t *testing.T) {
	items := ciFiller(45)
	out := reserveCriticalImpactSlots(items, 40, 25, ciIdle())
	for i := range items {
		if out[i].LeadKey != items[i].LeadKey {
			t.Fatalf("with no eligible critical rows the order must be untouched (idx %d)", i)
		}
	}
	items = append(items[:40:40], ciRow("one", "finishing-lane", 5, learning.ImpactSandboxEscape, string(learning.StageArtifact)))
	out = reserveCriticalImpactSlots(items, 40, 25, ciIdle())
	moved := 0
	for i := range out[:40] {
		if out[i].LeadKey != items[i].LeadKey {
			moved++
		}
	}
	if moved == 0 || moved > 38 {
		t.Fatalf("one critical row takes one slot, rest of the window keeps order (moved=%d)", moved)
	}
}

func TestReserveCriticalImpactSlotsIsBoundedByShare(t *testing.T) {
	items := ciFiller(40)
	for i := 0; i < 30; i++ {
		items = append(items, ciRow(fmt.Sprintf("k%d", i), "finishing-lane", 30, learning.ImpactKernelLPE, string(learning.StagePrimitive)))
	}
	out := reserveCriticalImpactSlots(items, 40, 25, ciIdle())
	crit := 0
	for _, it := range out[:40] {
		if it.CriticalReserved {
			crit++
		}
	}
	if crit != 10 {
		t.Fatalf("25%% of a 40-row window is 10 reserved slots, got %d", crit)
	}
	if got := reserveCriticalImpactSlots(items, 40, 0, ciIdle()); got[0].LeadKey != items[0].LeadKey || got[10].CriticalReserved {
		t.Fatal("share 0 disables the reservation")
	}
}

func TestReserveCriticalImpactSlotsHonorsEveryEligibilityGate(t *testing.T) {
	now := time.Now().Unix()
	mk := func(lead string) yieldNextItem {
		return ciRow(lead, "finishing-lane", 100, learning.ImpactKernelLPE, string(learning.StagePrimitive))
	}
	items := ciFiller(40)
	walled, parked, cooling, hardblocked, hw, blockedStatus, blockerClass, dup := mk("walled"), mk("parked"), mk("cooling"), mk("hard"), mk("hw"), mk("status"), mk("blocker"), mk("good")
	hw.HardwareGated = true
	blockedStatus.Status = "routed-no-progress"
	blockerClass.BlockerClass = "resource"
	items = append(items, walled, parked, cooling, hardblocked, hw, blockedStatus, blockerClass, dup, dup)
	g := criticalImpactGates{
		Now: now,
		Withheld: map[string]learning.EscalationWithhold{
			learning.EscalationQueueKey("walled"): {Kind: learning.EscalationWithholdTerminalWall},
			learning.EscalationQueueKey("parked"): {Kind: learning.EscalationWithholdZeroProgressPark},
		},
		HardBlocked: map[string]string{learning.EscalationQueueKey("hard"): "escalation-resource-blocker"},
		Cooling:     map[string]bool{learning.EscalationQueueKey("cooling"): true},
	}
	out := reserveCriticalImpactSlots(items, 40, 25, g)
	seen := map[string]int{}
	for _, it := range out[:40] {
		if it.CriticalReserved {
			seen[it.LeadKey]++
		}
	}
	if len(seen) != 1 || seen["good"] != 1 {
		t.Fatalf("only the clean lead, exactly once per window, may take a reserved slot: %v", seen)
	}
}

func TestAnnotateYieldImpactClassUsesTypedSourcesAndDefaultsOpen(t *testing.T) {
	esc := map[string]learning.Escalation{
		learning.EscalationQueueKey("lead-k"): {LeadKey: "lead-k", ImpactClass: learning.ImpactKernelLPE, Status: learning.StatusOpen},
	}
	items := []yieldNextItem{
		{Kind: "finishing-lane", LeadKey: "lead-k"},
		{Kind: "cve-miss-review", LeadKey: "cve-x", CVEComponent: "Kernel", CVECategory: "memory_corruption"},
		{Kind: yieldQueueKindZeroClickScout, LeadKey: "scout-1"},
		{Kind: "variant-diff", LeadKey: "plain", Why: "kernel LPE sandbox escape in prose"},
	}
	out := annotateYieldImpactClass(items, esc)
	want := []string{"kernel-lpe", "kernel-lpe", "zero-click-rce", ""}
	for i, w := range want {
		if out[i].ImpactClass != w {
			t.Fatalf("row %d (%s): class %q want %q", i, out[i].LeadKey, out[i].ImpactClass, w)
		}
	}
}

func TestFinishingLaneCapServesCriticalClassBeforeOthers(t *testing.T) {
	crit := finishingLaneCandidate{esc: learning.Escalation{LeadKey: "c", ImpactClass: learning.ImpactKernelLPE}, key: "c", priority: 1}
	plain := finishingLaneCandidate{esc: learning.Escalation{LeadKey: "p"}, key: "p", priority: 500, victim: "v"}
	cands := []finishingLaneCandidate{plain, crit}
	sortFinishingLaneCandidates(cands)
	if cands[0].key != "c" {
		t.Fatalf("a critical-class candidate must sort ahead inside the lane cap, got %s first", cands[0].key)
	}
}

// At the same rung, tier outranks lane priority: a kernel-LPE lead takes the single reserved slot
// over a higher-priority TCC lead.
func TestReserveCriticalImpactSlotsTierBeforePriorityAtSameStage(t *testing.T) {
	items := ciFiller(4)
	items = append(items,
		ciRow("tcc-prim", "high-reward-lead", 95, learning.ImpactTCCBypass, string(learning.StagePrimitive)),
		ciRow("kern-prim", "finishing-lane", 30, learning.ImpactKernelLPE, string(learning.StagePrimitive)),
	)
	out := reserveCriticalImpactSlots(items, 4, 25, ciIdle())
	in := map[string]bool{}
	for _, it := range out[:4] {
		in[criticalImpactLeadID(it)] = true
	}
	if !in[criticalImpactLeadID(ciRow("kern-prim", "finishing-lane", 30, learning.ImpactKernelLPE, string(learning.StagePrimitive)))] {
		t.Fatalf("kernel-LPE must win the single reserved slot over a higher-priority TCC lead at the same stage: %+v", out[:4])
	}
}
