package learning

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func hop(req, grants Position, cap Capability, i Interaction, c DefaultConfig, v UserVisible) ImpactHop {
	return ImpactHop{Requires: req, Grants: grants, Capability: cap, Interaction: i, Config: c, Visible: v}
}

func TestChainImpactPricesObjectiveStartInteractionConfig(t *testing.T) {
	rce := func(i Interaction, c DefaultConfig, v UserVisible) ChainImpactResult {
		return ChainImpact(PositionRemoteNetwork, []ImpactHop{hop(PositionRemoteNetwork, PositionUID501, CapabilityCodeExec, i, c, v)}, ChainImpactOptions{})
	}
	cases := []struct {
		name string
		got  ChainImpactResult
		tier string
	}{
		{"0-click remote code exec", rce(InteractionNone, ConfigDefault, VisibleSilent), "S"},
		{"one-click is one below", rce(InteractionOneClick, ConfigDefault, VisibleSilent), "A"},
		{"preview is one below", rce(InteractionPreview, ConfigDefault, VisibleNotification), "A"},
		{"multi-step is two below", rce(InteractionMultiStep, ConfigDefault, VisibleSilent), "B"},
		{"approval prompt is two below", rce(InteractionNone, ConfigDefault, VisibleApprovalPrompt), "B"},
		{"non-default config one below", rce(InteractionNone, ConfigNonDefault, VisibleSilent), "A"},
		{"multi-step + non-default", rce(InteractionMultiStep, ConfigNonDefault, VisibleSilent), "C"},
		{"unknown interaction is priced as one-click", rce(InteractionUnknown, ConfigUnknown, VisibleUnknown), "A"},
	}
	for _, c := range cases {
		if c.got.Tier != c.tier {
			t.Fatalf("%s: tier %q want %q (%+v)", c.name, c.got.Tier, c.tier, c.got)
		}
	}
	z := rce(InteractionNone, ConfigDefault, VisibleSilent)
	if z.Class != ImpactZeroClickRCE || z.Objective != ObjectiveSandboxEscapeCodeExec || z.DowngradeSteps != 0 {
		t.Fatalf("0-click result: %+v", z)
	}
	if got := rce(InteractionOneClick, ConfigDefault, VisibleSilent); got.Class != "" || got.BaseTier != "S" {
		t.Fatalf("a downgraded result keeps the base tier but names no class: %+v", got)
	}
}

func TestChainImpactFileAccessIsCUntilConversionAssumed(t *testing.T) {
	h := []ImpactHop{hop(PositionAppSandbox, PositionUID501, CapabilityFileWrite, InteractionNone, ConfigDefault, VisibleSilent)}
	typed := ChainImpact(PositionAppSandbox, h, ChainImpactOptions{})
	if typed.Tier != "C" || typed.Objective != ObjectiveSandboxEscapeFileAccess || typed.Class != ImpactPartialSandboxEscape {
		t.Fatalf("file access from the sandbox: %+v", typed)
	}
	pot := ChainImpact(PositionAppSandbox, h, ChainImpactOptions{AllowConversion: true, Assume: &EndState{Position: PositionUID501, Capability: CapabilityCodeExec}})
	if pot.Tier != "A" || pot.Objective != ObjectiveSandboxEscapeCodeExec {
		t.Fatalf("with the code-exec conversion the sandbox escape is A: %+v", pot)
	}
	if none := ChainImpact(PositionAppSandbox, nil, ChainImpactOptions{}); none.Tier != "" || none.Objective != "" {
		t.Fatalf("no hops prices nothing: %+v", none)
	}
}

func TestChainImpactKernelRWDataOnlyVsCodeExec(t *testing.T) {
	h := []ImpactHop{hop(PositionUID501, PositionKernel, CapabilityMemWrite, InteractionNone, ConfigDefault, VisibleSilent)}
	h[0].RW = true
	rw := ChainImpact(PositionUID501, h, ChainImpactOptions{})
	if rw.Tier != "A" || (rw.Objective != ObjectiveKernelRW && rw.Objective != ObjectiveRoot) {
		t.Fatalf("kernel R/W prices as the A-tier data-only route: %+v", rw)
	}
	pot := ChainImpact(PositionUID501, h, ChainImpactOptions{AllowConversion: true, Assume: &EndState{Position: PositionKernel, Capability: CapabilityCodeExec}})
	if pot.Objective != ObjectiveKernelCodeExec {
		t.Fatalf("potential reaches kernel code exec: %+v", pot)
	}
}

// fullEsc is an escalation row that passes EVERY per-hop red-team check on build "B1".
func fullEsc(key string, req, grants Position, rung string, comp string) Escalation {
	e := cEsc(key, req, grants, rung, StageArtifact, StatusOpen, comp)
	e.Build, e.SIPState, e.Interaction, e.DefaultConfig, e.UserVisible = "B1", "on", "none", "default", "silent"
	e.Mitigation = "none-needed"
	return e
}

func TestHopRedTeamEachFailingCheckYieldsNeedsWithAction(t *testing.T) {
	ctx := ChainContext{TargetBuild: "B1"}
	node := func(e Escalation) ChainNode { return ChainNodePool([]Escalation{e}, keepAll)[0] }
	base := fullEsc("rt", PositionUID501, PositionKernel, ips.RungArbitraryWrite, "k")
	if v := HopRedTeam(node(base), ctx); !v.Pass || len(v.Needs) != 0 {
		t.Fatalf("a fully typed hop must pass: %+v", v)
	}
	mut := map[string]func(*Escalation){
		"needs:artifact":       func(e *Escalation) { e.Stage = StagePrimitive },
		"needs:artifact-build": func(e *Escalation) { e.Build = "OTHER" },
		"needs:sip-on":         func(e *Escalation) { e.SIPState = "off" },
		"needs:interaction":    func(e *Escalation) { e.Interaction = "" },
		"needs:default-config": func(e *Escalation) { e.DefaultConfig = "" },
		"needs:rung":           func(e *Escalation) { e.GrantRung = "" },
		"needs:capability":     func(e *Escalation) { e.GrantRung = ips.RungRegisterControl },
		"needs:position":       func(e *Escalation) { e.Requires = "" },
	}
	for want, fn := range mut {
		e := base
		fn(&e)
		v := HopRedTeam(node(e), ctx)
		found := false
		for _, n := range v.Needs {
			if n.Need == want {
				found = n.Action != ""
			}
		}
		if v.Pass || !found {
			t.Fatalf("%s: want failing check with an action, got %+v", want, v)
		}
	}
	// kernel code-exec without a typed PAC/MIE answer needs the mitigation proof
	ce := fullEsc("ce", PositionUID501, PositionKernel, ips.RungCodeExec, "k2")
	ce.Mitigation = ""
	if v := HopRedTeam(node(ce), ctx); v.Pass || !strings.Contains(strings.Join(needIDs(v), ","), "needs:mitigation") {
		t.Fatalf("kernel code-exec must owe the mitigation proof: %+v", v)
	}
	// the SIP check is waived at the sandbox boundary (SIP-independent)
	sb := fullEsc("sb", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, "s")
	sb.SIPState = ""
	if v := HopRedTeam(node(sb), ctx); !v.Pass {
		t.Fatalf("sandbox-boundary hops are SIP-independent: %+v", v)
	}
	// excluded (patched / killed-fp) nodes fail their typed check
	n := node(base)
	n.Excluded = ChainExcludePatched
	if v := HopRedTeam(n, ctx); v.Pass || needIDs(v)[0] != "needs:not-patched" {
		t.Fatalf("patched: %+v", v)
	}
	n.Excluded = ChainExcludeKilledFP
	if v := HopRedTeam(n, ctx); v.Pass || needIDs(v)[0] != "needs:not-killed-fp" {
		t.Fatalf("killed-fp: %+v", v)
	}
}

func needIDs(v HopVerdict) []string {
	var out []string
	for _, n := range v.Needs {
		out = append(out, n.Need)
	}
	return out
}

func TestChainReportsTiersObjectiveAndProvenCountsOnlyPassingHops(t *testing.T) {
	chainTestRoot(t)
	ctx := ChainContext{TargetBuild: "B1"}
	icns := fullEsc("icns", PositionAppSandbox, PositionUID501, ips.RungArbitraryWrite, "finder")
	icns.GrantCapability = "file-write"
	raid := fullEsc("raid", PositionUID501, PositionKernel, ips.RungArbitraryWrite, "raid")
	raid.Stage = StagePrimitive
	probs := ChainHistory(nil)
	cands := ChainCandidatesCtx(ChainNodePool([]Escalation{icns, raid}, keepAll), probs, ctx)
	c, ok := candByID(cands, "icns > raid")
	if !ok {
		t.Fatalf("chain missing: %+v", cands)
	}
	if c.ProvenTier != "C" || c.ProvenObjective != ObjectiveSandboxEscapeFileAccess {
		t.Fatalf("only the passing icns hop counts: proven %q/%q", c.ProvenTier, c.ProvenObjective)
	}
	if c.PotentialTier != "S" || c.Objective != ObjectiveKernelCodeExec {
		t.Fatalf("potential if every hop and conversion completes: %q/%q", c.PotentialTier, c.Objective)
	}
	if c.Interaction != InteractionNone || c.DefaultConfig != ConfigDefault {
		t.Fatalf("chain modifiers are the worst hop: %s %s", c.Interaction, c.DefaultConfig)
	}
	if c.Tier == "" || TierRank(c.Tier) > TierRank(c.PotentialTier) || TierRank(c.Tier) < TierRank(c.ProvenTier) {
		t.Fatalf("proven <= tier <= potential violated: %s <= %s <= %s", c.ProvenTier, c.Tier, c.PotentialTier)
	}
	if len(c.Needs) < 2 || c.Needs[0] != "needs:pivot" || c.Needs[1] != "needs:artifact" {
		t.Fatalf("the loose hop needs its pivot verified, then the raid hop its artifact: %v", c.Needs)
	}
	// untyped modifiers: unknown interaction prices one tier lower and the proven tier is empty.
	icns2, raid2 := icns, raid
	icns2.Interaction, raid2.Interaction = "", ""
	c2, _ := candByID(ChainCandidatesCtx(ChainNodePool([]Escalation{icns2, raid2}, keepAll), probs, ctx), "icns > raid")
	if c2.PotentialTier != "A" || c2.ProvenTier != "" || c2.Interaction != InteractionUnknown {
		t.Fatalf("unknown interaction: potential %q proven %q interaction %s", c2.PotentialTier, c2.ProvenTier, c2.Interaction)
	}
}

// A chain's price is the best state held at ANY point along it: a lone kernel write without its leak does
// not prove root, but the sandbox escape before it is already held.
func TestChainImpactBestStateAlongTheChain(t *testing.T) {
	h := []ImpactHop{
		hop(PositionAppSandbox, PositionUID501, CapabilityCodeExec, InteractionNone, ConfigDefault, VisibleSilent),
		hop(PositionUID501, PositionKernel, CapabilityMemWrite, InteractionNone, ConfigDefault, VisibleSilent),
	}
	got := ChainImpact(PositionAppSandbox, h, ChainImpactOptions{})
	if got.Tier != "A" || got.Objective != ObjectiveSandboxEscapeCodeExec {
		t.Fatalf("a lone write proves only what the earlier hop holds: %+v", got)
	}
	h[1].RW = true
	if got := ChainImpact(PositionAppSandbox, h, ChainImpactOptions{}); got.Tier != "A" || !got.Direct {
		t.Fatalf("kernel R/W is a direct A-tier data-only route: %+v", got)
	}
	for _, r := range ObjectivesFor(PositionUID501, EndState{Position: PositionKernel, Capability: CapabilityMemWrite}) {
		if r.Objective == ObjectiveRoot && r.Direct {
			t.Fatalf("a lone write (no leak) must not claim root directly: %+v", r)
		}
	}
}
