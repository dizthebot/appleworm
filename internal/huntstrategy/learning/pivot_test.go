package learning

import (
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func pivotRoot(t *testing.T) { t.Helper(); chainTestRoot(t) }

func TestPivotCatalogIsUnverifiedAndTyped(t *testing.T) {
	seen := map[string]bool{}
	kinds := map[string]int{}
	for _, p := range PivotCatalog() {
		if seen[p.ID] || p.ID == "" {
			t.Fatalf("pivot ids must be unique and non-empty: %q", p.ID)
		}
		seen[p.ID] = true
		kinds[p.Kind]++
		if p.Status != PivotUnverified {
			t.Fatalf("the catalog never asserts a pivot works: %s is %q", p.ID, p.Status)
		}
		if p.Verify == "" || p.Mechanism == "" {
			t.Fatalf("%s needs a concrete runtime check and a named mechanism", p.ID)
		}
		switch p.Kind {
		case PivotKindDelivery:
			if d, ok := ParseDelivery(string(p.Delivery)); !ok || d == DeliveryUnknown || !p.From.Known() || !p.To.Known() {
				t.Fatalf("%s: delivery pivot needs a typed delivery and positions: %+v", p.ID, p)
			}
		case PivotKindCapability:
			if _, ok := ParseCapability(string(p.FromCapability)); !ok || !p.At.Known() || p.Precondition == "" {
				t.Fatalf("%s: capability pivot needs typed capabilities, position and precondition: %+v", p.ID, p)
			}
		}
		if _, ok := ParseInteraction(string(p.Interaction)); !ok || p.Interaction == InteractionUnknown {
			t.Fatalf("%s must carry a typed interaction", p.ID)
		}
	}
	if kinds[PivotKindDelivery] == 0 || kinds[PivotKindCapability] == 0 || kinds[PivotKindCombination] == 0 {
		t.Fatalf("all three kinds are seeded: %v", kinds)
	}
	if _, ok := PivotByID(PivotComboLeakWrite); !ok {
		t.Fatal("the combination pivot id constant must resolve")
	}
}

func TestPivotLedgerBuildMatchedAndValidated(t *testing.T) {
	pivotRoot(t)
	id := "delivery-quicklook-remote"
	if err := RecordPivotVerification(PivotVerification{ID: id, Verdict: "proven", Artifact: "a.log"}); err == nil {
		t.Fatal("a record without a build must be refused")
	}
	if err := RecordPivotVerification(PivotVerification{ID: "nope", Build: "B1", Verdict: "proven", Artifact: "a"}); err == nil {
		t.Fatal("an unknown pivot id must be refused")
	}
	if err := RecordPivotVerification(PivotVerification{ID: id, Build: "B1", Verdict: "maybe", Artifact: "a"}); err == nil {
		t.Fatal("an off-enum verdict must be refused")
	}
	if err := RecordPivotVerification(PivotVerification{ID: id, Build: "B1", Verdict: "proven", Artifact: "a.log"}); err != nil {
		t.Fatal(err)
	}
	recs := ReadPivotVerifications()
	if st := PivotStatuses(recs, "B1")[id]; st != PivotProven {
		t.Fatalf("proven on the matching build: %q", st)
	}
	if st := PivotStatuses(recs, "B2")[id]; st == PivotProven {
		t.Fatalf("proven on another build must NOT count: %q", st)
	}
	_ = RecordPivotVerification(PivotVerification{ID: id, Build: "B1", Verdict: "refuted", Artifact: "b.log"})
	if st := PivotStatuses(ReadPivotVerifications(), "B1")[id]; st != PivotRefuted {
		t.Fatalf("the latest record on the build wins: %q", st)
	}
}

func deliveryRow() (Escalation, Escalation) {
	// a kernel link reachable only through a quicklook-delivered file, behind an already-proven lower link
	k := fullEsc("kq", PositionUID501, PositionKernel, ips.RungCodeExec, "kq")
	k.Delivery = "quicklook"
	k.Mitigation = "pac-bypassed"
	return k, fullEsc("unused", PositionAppSandbox, PositionUID501, ips.RungCodeExec, "u")
}

func TestPivotUnverifiedDeliveryYieldsPivotHopProvenLowersRequires(t *testing.T) {
	pivotRoot(t)
	k, _ := deliveryRow()
	pool := ChainNodePool([]Escalation{k}, keepAll)
	probs := ChainHistory([]Escalation{k})
	ctx := ChainContext{TargetBuild: "B1"}
	var variant ChainCandidate
	for _, c := range ChainCandidatesCtx(pool, probs, ctx) {
		if c.Start == PositionRemoteNetwork && c.Links[0].LeadKey == "kq" {
			variant = c
		}
	}
	if variant.ID == "" {
		t.Fatalf("an unverified delivery pivot must still yield a remote-start candidate: %+v", ChainCandidatesCtx(pool, probs, ctx))
	}
	hasPivot := false
	for _, h := range variant.Hops {
		if h.Kind == ChainHopPivot && h.Verdict == "needs-verification" && h.P > 0 && h.P < 1 {
			hasPivot = true
		}
	}
	if !hasPivot || !variant.NeedsHopVerification || variant.ComposableNow {
		t.Fatalf("unverified pivot: pivot hop with a Beta prior, needs_hop_verification, never strict: %+v", variant.Hops)
	}
	if variant.ProvenTier != "" {
		t.Fatalf("an unverified pivot proves nothing: %q", variant.ProvenTier)
	}
	// proven on the matching build -> p=1, hop proven, proven tier priced, EV rises
	if err := RecordPivotVerification(PivotVerification{ID: "delivery-quicklook-remote", Build: "B1", Verdict: "proven", Artifact: "x"}); err != nil {
		t.Fatal(err)
	}
	ctx2 := NewChainContext("B1")
	var after ChainCandidate
	for _, c := range ChainCandidatesCtx(pool, probs, ctx2) {
		if c.Start == PositionRemoteNetwork && c.Links[0].LeadKey == "kq" {
			after = c
		}
	}
	if after.NeedsHopVerification || after.EV <= variant.EV || after.ProvenTier == "" {
		t.Fatalf("a proven pivot lowers the requirement: ev %v -> %v proven %q needs %v", variant.EV, after.EV, after.ProvenTier, after.NeedsHopVerification)
	}
	// proven on ANOTHER build is still unverified here
	ctx3 := NewChainContext("B2")
	for _, c := range ChainCandidatesCtx(pool, probs, ctx3) {
		if c.Start == PositionRemoteNetwork && c.Links[0].LeadKey == "kq" && !c.NeedsHopVerification {
			t.Fatal("a pivot proven on another build must not count")
		}
	}
	// refuted -> no variant at all
	_ = RecordPivotVerification(PivotVerification{ID: "delivery-quicklook-remote", Build: "B3", Verdict: "refuted", Artifact: "y"})
	for _, c := range ChainCandidatesCtx(pool, probs, NewChainContext("B3")) {
		if c.Start == PositionRemoteNetwork {
			t.Fatalf("a refuted pivot yields no candidate: %+v", c.ID)
		}
	}
}

func TestPivotCapabilityPivotReplacesLooseHopWhenProven(t *testing.T) {
	pivotRoot(t)
	icns := fullEsc("icns", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, "finder")
	icns.GrantCapability = "file-write"
	raid := fullEsc("raid", PositionUID501, PositionKernel, ips.RungCodeExec, "raid")
	raid.Mitigation = "pac-bypassed"
	rows := []Escalation{icns, raid}
	pool, probs := ChainNodePool(rows, keepAll), ChainHistory(rows)
	get := func(ctx ChainContext) ChainCandidate {
		c, _ := candByID(ChainCandidatesCtx(pool, probs, ctx), "icns > raid")
		return c
	}
	un := get(ChainContext{TargetBuild: "B1"})
	hasPivotHop := false
	for _, h := range un.Hops {
		if h.Kind == ChainHopPivot {
			hasPivotHop = true
		}
	}
	if !hasPivotHop || !un.NeedsHopVerification || un.ComposableNow {
		t.Fatalf("unverified file-write -> code-exec pivot: pivot hop, needs verification: %+v", un.Hops)
	}
	_ = RecordPivotVerification(PivotVerification{ID: "capability-launchagent-file-write-uid501", Build: "B1", Verdict: "proven", Artifact: "z"})
	pr := get(NewChainContext("B1"))
	if pr.NeedsHopVerification || pr.EV <= un.EV || pr.ProvenTier != "A" && pr.ProvenTier != "S" {
		t.Fatalf("a proven capability pivot removes the loose hop: ev %v->%v proven %q", un.EV, pr.EV, pr.ProvenTier)
	}
}

func TestChainPivotPointsRankByMarginalEV(t *testing.T) {
	pivotRoot(t)
	k, _ := deliveryRow()
	rows := []Escalation{k}
	pool, probs := ChainNodePool(rows, keepAll), ChainHistory(rows)
	rep := ChainPivotPoints(pool, probs, ChainContext{TargetBuild: "B1"})
	if len(rep.Points) == 0 || rep.Points[0].Kind != "pivot" || rep.Points[0].ID != "delivery-quicklook-remote" || rep.Points[0].Gain <= 0 {
		t.Fatalf("the only pivot that unlocks the row must rank first with positive marginal EV: %+v", rep.Points)
	}
	for i := 1; i < len(rep.Points); i++ {
		if rep.Points[i].Gain > rep.Points[i-1].Gain {
			t.Fatalf("points must be sorted by gain: %+v", rep.Points)
		}
	}
	if len(rep.WorkItems) == 0 || rep.WorkItems[0].Verify == "" || rep.WorkItems[0].Record == "" {
		t.Fatalf("work items carry the concrete runtime check and the record command: %+v", rep.WorkItems)
	}
	_ = RecordPivotVerification(PivotVerification{ID: "delivery-quicklook-remote", Build: "B1", Verdict: "proven", Artifact: "x"})
	rep2 := ChainPivotPoints(pool, probs, NewChainContext("B1"))
	for _, w := range rep2.WorkItems {
		if w.ID == "delivery-quicklook-remote" {
			t.Fatal("a proven pivot is no longer a verification work item")
		}
	}
}
