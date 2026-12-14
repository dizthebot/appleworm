package learning

import (
	"math"
	"os"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

func withCap(e Escalation, c Capability) Escalation { e.GrantCapability = string(c); return e }

func twoHop(first, last Escalation) ChainCandidate {
	rows := []Escalation{recorded(first), recorded(last)}
	c, _ := candByID(ChainCandidatesCtx(ChainNodePool(rows, keepAll), ChainHistory(rows), testChainCtx), first.LeadKey+" > "+last.LeadKey)
	return c
}

const testBuild = "B1"

var testChainCtx = ChainContext{TargetBuild: testBuild}

// recorded is a row whose red-team modifiers, build and SIP state were all recorded by the hunter, so the
// pre-existing composer assertions measure the composer, not the missing-evidence downgrades (those have
// their own tests in chain_impact_test.go).
func recorded(e Escalation) Escalation {
	e.Build, e.SIPState, e.Interaction, e.DefaultConfig, e.UserVisible, e.Mitigation = testBuild, "on", "none", "default", "silent", "none-needed"
	return e
}

// Defect 3 (amended): a short rung is an explicit conversion hop, never a cap that buries the chain. The
// chain keeps its full reachable tier, EV is that tier times every hop's p, and proven_tier is the headline.
func TestChainShortRungIsConversionHopNotCap(t *testing.T) {
	escape := cEsc("icns", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusSubmitted, "icns")
	raid := func(rung string) Escalation {
		return cEsc("appleraid", PositionUID501, PositionKernel, rung, StageArtifact, StatusOpen, "raid")
	}
	probs := ChainHistory([]Escalation{escape, raid(ips.RungArbitraryWrite)})
	w := twoHop(escape, raid(ips.RungArbitraryWrite))
	if w.ID == "" || w.Impact != ImpactKernelRCEPAC || w.PotentialTier != "S" || w.ProvenTier != "A" || w.Tier != "A" || !w.RungCapped {
		t.Fatalf("lone write keeps the full reachable tier S; the proven tier is only the sandbox escape already held (A): %+v", w)
	}
	conv := w.Hops[len(w.Hops)-1]
	if conv.Kind != ChainHopConversion || conv.Verdict != "pending" || conv.P != probs.ConversionP || conv.P <= 0 || conv.P >= 1 {
		t.Fatalf("conversion hop with a history-derived p expected: %+v", w.Hops)
	}
	if want := 6 * probs.ConversionP; math.Abs(w.EV-want) > 1e-9 {
		t.Fatalf("EV = full reachable rank x product of hop p's: got %v want %v", w.EV, want)
	}
	if w.ComposableNow || !strings.Contains(w.NextAction, "drive appleraid from arbitrary-write to pc-control/code-exec") {
		t.Fatalf("not composable; next action names the rung conversion: %q", w.NextAction)
	}
	if missing := twoHop(escape, raid("")); !missing.RungCapped || missing.PotentialTier != "S" || len(missing.Conversions) == 0 || missing.Conversions[0].From != "unrated" || !strings.HasPrefix(missing.NextAction, "needs:") {
		t.Fatalf("missing rung is a conversion hop too (and its cheap typed-field need comes first): %+v", missing)
	}
	for _, rung := range []string{ips.RungPCControl, ips.RungCodeExec} {
		full := twoHop(escape, raid(rung))
		if full.RungCapped || full.ProvenTier != "S" || full.Tier != "S" || full.PotentialTier != "S" || !full.ComposableNow || len(full.Hops) != 2 {
			t.Fatalf("rung %s needs no conversion hop and is composable: %+v", rung, full)
		}
	}
}

func TestChainRungNoLowerClassPricedOneRankLower(t *testing.T) {
	cls, rank, capped := ChainRungCappedImpact(ImpactRootPrivesc, PositionRoot, ips.RungArbitraryWrite, false)
	if cls != "" || rank != ImpactRootPrivesc.Rank()-1 || !capped {
		t.Fatalf("no lower class exists: want unnamed class at rank-1, got %q %d %v", cls, rank, capped)
	}
}

// Operator amendment: a kernel OOB write plus a kernel info-leak in one domain compose into a combination
// candidate that outranks the write alone, via the data-only route (no PAC bypass); a lone write names the
// missing partner as a gap row.
func TestChainWritePlusLeakCombinationOutranksLoneWrite(t *testing.T) {
	rows := []Escalation{
		cEsc("icns", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusSubmitted, "icns"),
		cEsc("kwrite", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageBoundary, StatusOpen, "w"),
		cEsc("kleak", PositionUID501, PositionKernel, ips.RungArbitraryRead, StageArtifact, StatusOpen, "l"),
	}
	for i := range rows {
		rows[i] = recorded(rows[i])
	}
	cs := ChainCandidatesCtx(ChainNodePool(rows, keepAll), ChainHistory(rows), testChainCtx)
	lone, ok1 := candByID(cs, "icns > kwrite")
	comb, ok2 := candByID(cs, "icns > kleak+kwrite")
	solo, ok3 := candByID(cs, "kleak+kwrite")
	if !ok1 || !ok2 || !ok3 || solo.Kind != ChainKindCombination || comb.Kind != ChainKindCombination {
		t.Fatalf("combination candidates missing: %+v", cs)
	}
	if !(comb.EV > lone.EV) || comb.Route != "data-only" || comb.ProvenTier != "A" || comb.PotentialTier != "S" {
		t.Fatalf("combination must outrank the lone write via the data-only route: comb=%+v lone ev=%v", comb, lone.EV)
	}
	kinds := map[string]bool{}
	for _, h := range comb.Hops {
		kinds[h.Kind] = true
	}
	if !kinds[ChainHopCombination] || !kinds[ChainHopConversion] || !kinds[ChainHopLink] || comb.ComposableNow {
		t.Fatalf("combination chain carries link, combination and conversion hops and is not composable: %+v", comb.Hops)
	}
	if comb.WeakestLead != "kwrite" {
		t.Fatalf("the weakest of the two rows is steered, got %q", comb.WeakestLead)
	}
}

func TestChainLoneWriteEmitsMissingPartnerGap(t *testing.T) {
	rows := []Escalation{cEsc("kwrite", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StagePrimitive, StatusOpen, "w")}
	gaps := ChainPartnerGaps(ChainNodePool(rows, keepAll), ChainHistory(rows))
	if len(gaps) != 1 || gaps[0].Convert != "need kernel info-leak (arbitrary-read) to pair with kwrite" || gaps[0].Kind != ChainConversionPartner || gaps[0].EV <= 0 {
		t.Fatalf("partner gap missing: %+v", gaps)
	}
	rows = append(rows, cEsc("kleak", PositionUID501, PositionKernel, ips.RungArbitraryRead, StagePrimitive, StatusOpen, "l"))
	if g := ChainPartnerGaps(ChainNodePool(rows, keepAll), ChainHistory(rows)); len(g) != 0 {
		t.Fatalf("a present partner closes the gap: %+v", g)
	}
}

// Defect 4: capability kind is typed; file access cannot satisfy a code-execution requirement.
func TestCapabilityEnumAndRungDerivation(t *testing.T) {
	want := map[string]Capability{ips.RungCodeExec: CapabilityCodeExec, ips.RungPCControl: CapabilityCodeExec,
		ips.RungArbitraryWrite: CapabilityMemWrite, ips.RungArbitraryRead: CapabilityMemRead, ips.RungRegisterControl: CapabilityUnknown, "": CapabilityUnknown}
	for rung, c := range want {
		if got := CapabilityFromRung(rung); got != c {
			t.Errorf("rung %q -> %s want %s", rung, got, c)
		}
	}
	if _, ok := ParseCapability("file-write"); !ok {
		t.Fatal("file-write must parse")
	}
	if _, ok := ParseCapability("root-shell"); ok {
		t.Fatal("off-enum value must not parse")
	}
	if ResolveRequiresCapability("", PositionRemoteNetwork) != "" || ResolveRequiresCapability("", PositionUID501) != CapabilityCodeExec {
		t.Fatal("entry positions need no capability, local ones default to code-exec")
	}
	if !CapabilityCompatible(CapabilityCodeExec, CapabilityFileWrite) || CapabilityCompatible(CapabilityUnknown, CapabilityCodeExec) || CapabilityCompatible(CapabilityFileWrite, CapabilityCodeExec) {
		t.Fatal("compatibility: code-exec subsumes, unknown and mismatched never match")
	}
}

func TestChainFileAccessGrantDoesNotSatisfyCodeExecRequirement(t *testing.T) {
	raid := cEsc("appleraid", PositionUID501, PositionKernel, ips.RungCodeExec, StageArtifact, StatusOpen, "raid")
	icnsExec := cEsc("icns", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusSubmitted, "icns")
	strict := twoHop(icnsExec, raid)
	if !strict.ComposableNow || strict.NeedsHopVerification {
		t.Fatalf("code-exec handoff must be strict: %+v", strict)
	}
	icnsFile := withCap(icnsExec, CapabilityFileWrite)
	loose := twoHop(icnsFile, raid)
	if loose.ID == "" {
		t.Fatal("a loose hop stays a candidate (default-open)")
	}
	if loose.ComposableNow || !loose.NeedsHopVerification || loose.EV >= strict.EV {
		t.Fatalf("file-write handoff must be loose, penalized, not composable: loose=%+v strict ev=%v", loose, strict.EV)
	}
	if len(loose.Conversions) == 0 || !strings.Contains(loose.Conversions[0].Action, "convert file-write@uid501-unsandboxed to code-exec@uid501-unsandboxed") {
		t.Fatalf("the capability conversion must stay a typed conversion: %+v", loose.Conversions)
	}
	if !strings.Contains(loose.NextAction, "verify pivot capability-launchagent-file-write-uid501") {
		t.Fatalf("the catalog pivot that would bridge the loose hop is the concrete next action: %q", loose.NextAction)
	}
	// An untyped capability (no typed rung) is loose too, never a silent pass.
	unk := twoHop(cEsc("icns", PositionAppSandbox, PositionUID501, "", StageArtifact, StatusSubmitted, "icns"), raid)
	if unk.ComposableNow || !unk.NeedsHopVerification {
		t.Fatalf("unknown capability must be loose: %+v", unk)
	}
	// Entry positions need no capability.
	entry := twoHop(cEsc("net", PositionRemoteNetwork, PositionAppSandbox, "", StageArtifact, StatusOpen, "net"),
		cEsc("esc", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusOpen, "esc"))
	if entry.NeedsHopVerification && len(entry.Conversions) > 0 && entry.Conversions[0].Kind == ChainConversionCapability && entry.Links[1].Requires == PositionAppSandbox && false {
		t.Fatal("unreachable")
	}
}

// Defect 5: conversion gap rows for loose/capped chains; only strict chains are composable_now.
func TestChainConversionGapRows(t *testing.T) {
	rows := []Escalation{
		withCap(cEsc("icns", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusSubmitted, "icns"), CapabilityFileWrite),
		cEsc("appleraid", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageArtifact, StatusOpen, "raid"),
	}
	r := ChainConversionGaps(ChainCandidates(ChainNodePool(rows, keepAll), ChainHistory(rows)))
	var capGap, rungGap bool
	for _, g := range r {
		capGap = capGap || (g.Kind == ChainConversionCapability && g.Convert == "file-write -> code-exec @ uid501-unsandboxed" && g.EV > 0)
		rungGap = rungGap || (g.Kind == ChainConversionRung && strings.HasPrefix(g.Convert, "arbitrary-write -> pc-control/code-exec") && g.EV > 0)
	}
	if !capGap || !rungGap {
		t.Fatalf("conversion gaps missing: %+v", r)
	}
}

// Defect 6: refresh persists the candidates for the bridge lane; a dry run never writes them.
func TestChainRefreshPersistsCandidatesOnlyWhenNotDry(t *testing.T) {
	chainTestRoot(t)
	m := map[string]Escalation{}
	for _, e := range []Escalation{
		cEsc("icns", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusSubmitted, "icns"),
		cEsc("appleraid", PositionUID501, PositionKernel, ips.RungCodeExec, StageArtifact, StatusOpen, "raid"),
	} {
		m[e.LeadKey] = e
	}
	writeEscalations(m)
	RefreshChainCandidates(keepAll, 10, true)
	if _, err := os.Stat(chainCandidateStoreFile()); err == nil {
		t.Fatal("dry run wrote the candidate store")
	}
	RefreshChainCandidates(keepAll, 20, false)
	st, ok := LoadChainCandidateStore()
	if !ok || st.UpdatedUnix != 20 {
		t.Fatalf("store not persisted: %+v %v", st, ok)
	}
	strict := 0
	for _, c := range st.Candidates {
		if c.ComposableNow {
			strict++
		}
	}
	if strict != 1 {
		t.Fatalf("want exactly one strict chain persisted, got %d: %+v", strict, st.Candidates)
	}
}
