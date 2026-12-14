package learning

import (
	"fmt"
	"math"
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func chainTestRoot(t *testing.T) {
	t.Helper()
	old := DataRoot()
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(old) })
}

func cEsc(key string, req, grants Position, rung string, stage Stage, status EscStatus, comp string) Escalation {
	return Escalation{LeadKey: key, Surface: key + "-surface", ComponentClass: comp, Requires: req, Grants: grants,
		GrantRung: rung, Stage: stage, Status: status, PositionProvenance: PositionProvenanceHunter}
}

func keepAll(Escalation) string { return "" }

func candByID(cs []ChainCandidate, id string) (ChainCandidate, bool) {
	for _, c := range cs {
		if c.ID == id {
			return c, true
		}
	}
	return ChainCandidate{}, false
}

func filler(n int, stage Stage, prefix string) []Escalation {
	var out []Escalation
	for i := 0; i < n; i++ {
		out = append(out, Escalation{LeadKey: fmt.Sprintf("%s-%d", prefix, i), Stage: stage, Status: StatusOpen})
	}
	return out
}

func TestChainPoolWalledForImpactIncludedKilledFPExcluded(t *testing.T) {
	chainTestRoot(t)
	walled := cEsc("walled-impact", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StagePrimitive, StatusWalled, "a")
	walled.WallReason = "hard_wall:primitive=standalone impact too low"
	killed := cEsc("killed", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StagePrimitive, StatusWalled, "b")
	killed.WallReason = killedFalsePositiveTerminalReason
	pool := ChainNodePool([]Escalation{walled, killed}, DefaultChainExcluder(""))
	by := map[string]ChainNode{}
	for _, n := range pool {
		by[n.Identity] = n
	}
	if by["walled-impact"].Excluded != "" {
		t.Fatalf("walled-for-impact node must stay in: %+v", by["walled-impact"])
	}
	if by["killed"].Excluded != ChainExcludeKilledFP {
		t.Fatalf("killed-fp node must be excluded: %+v", by["killed"])
	}
	if got := ChainCandidates(pool, ChainHistory(nil)); len(got) != 0 {
		t.Fatalf("excluded node must not compose: %+v", got)
	}
	live := cEsc("live", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "c")
	pool = ChainNodePool([]Escalation{walled, live}, DefaultChainExcluder(""))
	if got := ChainCandidates(pool, ChainHistory(nil)); len(got) == 0 || got[0].ComposableNow {
		t.Fatalf("walled + boundary node must form a NON-composable candidate: %+v", got)
	}
}

func TestChainThreeHopPath(t *testing.T) {
	rows := []Escalation{
		cEsc("n1", PositionRemoteNetwork, PositionAppSandbox, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "a"),
		cEsc("n2", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "b"),
		cEsc("n3", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageArtifact, StatusOpen, "c"),
	}
	probs := ChainHistory(rows)
	cs := ChainCandidates(ChainNodePool(rows, keepAll), probs)
	c, ok := candByID(cs, "n1 > n2 > n3")
	if !ok {
		t.Fatalf("3-hop path missing: %+v", cs)
	}
	if c.Impact != ImpactZeroClickRCE || c.ComposableNow || len(c.Links) != 3 || c.EV <= 0 {
		t.Fatalf("bad 3-hop candidate: %+v", c)
	}
	if c.WeakestLead != "n1" {
		t.Fatalf("weakest link should be the boundary-stage link, got %q", c.WeakestLead)
	}
}

func TestChainEVMovesWithHistory(t *testing.T) {
	rows := []Escalation{
		cEsc("p1", PositionRemoteNetwork, PositionAppSandbox, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "a"),
		cEsc("p2", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "b"),
		cEsc("q1", PositionAdjacentWireless, PositionAppSandbox, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "c"),
		cEsc("q2", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StageArtifact, StatusOpen, "d"),
	}
	pool := ChainNodePool(rows, keepAll)
	// Primitives convert, boundaries do not.
	h1 := ChainHistory(append(filler(20, StageBoundary, "f1b"), filler(2, StageArtifact, "f1a")...))
	// Boundaries convert, primitives do not.
	h2 := ChainHistory(append(filler(1, StageBoundary, "f2b"), filler(9, StagePrimitive, "f2p")...))
	if !(h1.PrimitiveToArtifact > h1.BoundaryToPrimitive && h2.BoundaryToPrimitive > h2.PrimitiveToArtifact) {
		t.Fatalf("history fixtures wrong: %+v %+v", h1, h2)
	}
	evP1, _ := candByID(ChainCandidates(pool, h1), "p1 > p2")
	evQ1, _ := candByID(ChainCandidates(pool, h1), "q1 > q2")
	evP2, _ := candByID(ChainCandidates(pool, h2), "p1 > p2")
	evQ2, _ := candByID(ChainCandidates(pool, h2), "q1 > q2")
	if !(evP1.EV > evQ1.EV) || !(evQ2.EV > evP2.EV) {
		t.Fatalf("EV ordering must follow history: h1 P=%.4f Q=%.4f; h2 P=%.4f Q=%.4f", evP1.EV, evQ1.EV, evP2.EV, evQ2.EV)
	}
}

func TestChainNoSameComponentAndUnknownNeverCompose(t *testing.T) {
	same := []Escalation{
		cEsc("s1", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "shared"),
		cEsc("s2", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "shared"),
		cEsc("yield:s1", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, ""),
	}
	pool := ChainNodePool(same[:2], keepAll)
	if got := ChainCandidates(pool, ChainHistory(nil)); len(got) != 0 {
		t.Fatalf("same-component chain composed: %+v", got)
	}
	unk := []Escalation{
		cEsc("u1", PositionAppSandbox, PositionUnknown, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "a"),
		cEsc("u2", PositionUnknown, PositionKernel, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "b"),
		{LeadKey: "u3", Stage: StagePrimitive, Status: StatusOpen},
	}
	if got := ChainCandidates(ChainNodePool(unk, keepAll), ChainHistory(nil)); len(got) != 0 {
		t.Fatalf("unknown positions composed: %+v", got)
	}
}

func TestChainSubmittedFindingIsProvenLink(t *testing.T) {
	rows := []Escalation{
		cEsc("sent", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StageArtifact, StatusSubmitted, "a"),
		cEsc("kern", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "b"),
	}
	probs := ChainHistory(rows)
	pool := ChainNodePool(rows, keepAll)
	c, ok := candByID(ChainCandidates(pool, probs), "sent > kern")
	if !ok || c.Links[0].LinkSource != ChainLinkSourceSubmitted || c.Links[0].P != 1 || c.WeakestLead != "kern" {
		t.Fatalf("submitted link not proven/marked: %+v", c)
	}
}

func TestChainRungUpgradeLeakPlusWrite(t *testing.T) {
	rows := []Escalation{
		cEsc("leak", PositionUID501, PositionKernel, ips.RungArbitraryRead, StagePrimitive, StatusOpen, "a"),
		cEsc("write", PositionUID501, PositionKernel, ips.RungRegisterControl, StagePrimitive, StatusOpen, "b"),
		cEsc("untyped-rung", PositionUID501, PositionKernel, "", StagePrimitive, StatusOpen, "c"),
	}
	cs := ChainCandidates(ChainNodePool(rows, keepAll), ChainHistory(rows))
	c, ok := candByID(cs, "leak+write")
	if !ok || c.Kind != ChainKindCombination || c.Impact != ImpactKernelLPE {
		t.Fatalf("rung-upgrade chain missing: %+v", cs)
	}
	for _, c := range cs {
		for _, l := range c.Links {
			if l.Identity == "untyped-rung" {
				t.Fatalf("untyped rung must not compose: %+v", c)
			}
		}
	}
}

func TestChainDemandLandsOnWeakestLinkAndClears(t *testing.T) {
	chainTestRoot(t)
	rows := []Escalation{
		cEsc("strong", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StageArtifact, StatusOpen, "a"),
		cEsc("weak", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "b"),
		cEsc("bystander", PositionUnknown, PositionUnknown, "", StageBoundary, StatusOpen, "c"),
	}
	m := map[string]Escalation{}
	for _, e := range rows {
		m[e.LeadKey] = e
	}
	writeEscalations(m)
	r := RefreshChainCandidates(keepAll, 1000, false)
	if r.DemandSet != 1 {
		t.Fatalf("demand set=%d want 1: %+v", r.DemandSet, r.Demand)
	}
	got := readEscalations()
	if w := got["weak"]; w.ChainDemandBonus < 1 || w.ChainDemandBonus > ChainDemandBonusCap || w.ChainDemandID != "strong > weak" || w.ChainDemandRole != "weakest-link" || w.ChainDemandUnix != 1000 {
		t.Fatalf("weak link not stamped: %+v", w)
	}
	if got["strong"].ChainDemandBonus != 0 || got["bystander"].ChainDemandBonus != 0 {
		t.Fatalf("bonus leaked onto non-weakest rows")
	}
	// A second identical run keeps the stamped time (no churn).
	RefreshChainCandidates(keepAll, 2000, false)
	if readEscalations()["weak"].ChainDemandUnix != 1000 {
		t.Fatalf("unchanged demand must not move updated time")
	}
	// The partner disappears: the chain is gone, the bonus must clear.
	cur := readEscalations()
	delete(cur, "strong")
	writeEscalations(cur)
	r = RefreshChainCandidates(keepAll, 3000, false)
	if r.DemandCleared != 1 || readEscalations()["weak"].ChainDemandBonus != 0 || readEscalations()["weak"].ChainDemandID != "" {
		t.Fatalf("demand not cleared: %+v %+v", r, readEscalations()["weak"])
	}
	// Dry run writes nothing.
	m["strong"] = rows[0]
	writeEscalations(m)
	RefreshChainCandidates(keepAll, 4000, true)
	if readEscalations()["weak"].ChainDemandBonus != 0 {
		t.Fatalf("dry run wrote demand")
	}
}

func TestChainGapRowsEmitted(t *testing.T) {
	rows := []Escalation{cEsc("lonely", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "victim")}
	gaps := ChainGaps(ChainNodePool(rows, keepAll), ChainHistory(rows))
	if len(gaps) != 1 || gaps[0].To != PositionUID501 || gaps[0].From == "" || gaps[0].EV <= 0 || gaps[0].VictimContext != "victim" || gaps[0].ExampleChain == "" || gaps[0].OnlyExcludedProviders {
		t.Fatalf("gap row wrong: %+v", gaps)
	}
	// A provider that exists only as a killed-fp node is flagged, and the gap remains.
	killed := cEsc("provider", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StageArtifact, StatusWalled, "p")
	killed.WallReason = killedFalsePositiveTerminalReason
	pool := ChainNodePool([]Escalation{rows[0], killed}, func(e Escalation) string {
		if e.WallReason == killedFalsePositiveTerminalReason {
			return ChainExcludeKilledFP
		}
		return ""
	})
	gaps = ChainGaps(pool, ChainHistory(rows))
	if len(gaps) != 1 || !gaps[0].OnlyExcludedProviders {
		t.Fatalf("excluded-only provider not flagged: %+v", gaps)
	}
	// With a live provider the gap disappears.
	live := cEsc("provider", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StageArtifact, StatusOpen, "p")
	for _, g := range ChainGaps(ChainNodePool([]Escalation{rows[0], live}, keepAll), ChainHistory(rows)) {
		if g.To == PositionUID501 {
			t.Fatalf("gap into uid501 despite a live provider: %+v", g)
		}
	}
}

func TestChainHopMismatchDownWeights(t *testing.T) {
	mk := func(compB string) ChainCandidate {
		rows := []Escalation{
			cEsc("m1", PositionRemoteNetwork, PositionAppSandbox, ips.RungCodeExec, StagePrimitive, StatusOpen, "a"), // code-exec: a strict capability handoff, so only the victim mismatch moves EV
			cEsc("m2", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, compB),
		}
		c, _ := candByID(ChainCandidates(ChainNodePool(rows, keepAll), ChainHistory(rows)), "m1 > m2")
		return c
	}
	base, mismatch := mk(""), mk("b")
	if base.EV == 0 || base.NeedsHopVerification || !mismatch.NeedsHopVerification || math.Abs(mismatch.EV-base.EV*ChainHopMismatchFactor) > 1e-9 {
		t.Fatalf("mismatch not down-weighted: base=%+v mismatch=%+v", base, mismatch)
	}
}

func TestChainVariantsOfOneWeakLinkAreBoundedAndDemandCountsDistinctLeads(t *testing.T) {
	rows := []Escalation{cEsc("weak", PositionRemoteNetwork, PositionAppSandbox, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "w")}
	for i := 0; i < 5; i++ {
		rows = append(rows, cEsc(fmt.Sprintf("k%d", i), PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, StageArtifact, StatusOpen, fmt.Sprintf("c%d", i)))
	}
	rows = append(rows, cEsc("other", PositionAdjacentWireless, PositionAppSandbox, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "o"))
	cs := ChainCandidates(ChainNodePool(rows, keepAll), ChainHistory(rows))
	weak := 0
	for _, c := range cs {
		if c.WeakestLead == "weak" {
			weak++
		}
	}
	if weak != ChainPerSignatureCap {
		t.Fatalf("variants sharing one weak link not bounded: %d", weak)
	}
	plan := ChainDemandPlan(cs)
	if len(plan) != 2 || plan["weak"].Bonus == 0 || plan["other"].Bonus == 0 {
		t.Fatalf("demand must reach both distinct weak leads: %+v", plan)
	}
}
