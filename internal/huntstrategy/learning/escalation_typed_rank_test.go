package learning

import (
	"testing"
	"time"
)

// The escalation lane must order fresh leads by structured signals only: stage first, then the typed
// payout ImpactClass. A hardcoded surface substring ("rapportd") and a free-text NextMutation keyword
// ("forced_unblocker") used to add +70/+85, which outranked every stage on the ladder.
func TestEscalationRankingUsesTypedImpactNotSubstrings(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	OpenEscalation("a-rapportd-lead", "rapportd / Rapport.framework", "0x4141414141", "a.ips")
	OpenEscalation("b-kernel-lead", "IOKit user client", "0x4242424242", "b.ips")
	if !SetEscalationImpactClassExplicit("b-kernel-lead", ImpactKernelLPE) {
		t.Fatal("classify b-kernel-lead")
	}
	OpenPrimitiveEscalation("c-forced-lead", "some daemon", "c.txt", "forced_unblocker: resume first")

	ranked := rankedEscalationCandidates(time.Now().Unix(), nil)
	var order []string
	for _, e := range ranked {
		order = append(order, e.LeadKey)
	}
	want := []string{"b-kernel-lead", "a-rapportd-lead", "c-forced-lead"}
	if len(order) != len(want) {
		t.Fatalf("ranked=%v want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("ranked=%v want %v (stage first, then typed impact class; no substring boosts)", order, want)
		}
	}
}

// The rung tiebreak must read the class through EscalationImpactClass (stored OR derived from the
// typed TargetFlag/ComponentClass columns), the same accessor the yield critical-impact lane uses, so a
// row whose class is only derivable is not ranked as unclassified by one lane and critical by the other.
func TestEscalationRankingUsesDerivedImpactClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })

	OpenEscalation("a-plain-lead", "some daemon", "0x4141414141", "a.ips")
	OpenEscalation("b-kernel-flag-lead", "some kext", "0x4242424242", "b.ips")
	m := readEscalations()
	e := m["b-kernel-flag-lead"]
	e.TargetFlag = "commpage-kernel"
	m["b-kernel-flag-lead"] = e
	writeEscalations(m)
	if got := EscalationImpactClass(m["b-kernel-flag-lead"]); got != ImpactKernelLPE {
		t.Fatalf("fixture: derived class = %q", got)
	}

	ranked := rankedEscalationCandidates(time.Now().Unix(), nil)
	if len(ranked) != 2 || ranked[0].LeadKey != "b-kernel-flag-lead" {
		var order []string
		for _, r := range ranked {
			order = append(order, r.LeadKey)
		}
		t.Fatalf("ranked=%v: a derived kernel-lpe row must lead its rung", order)
	}
}
