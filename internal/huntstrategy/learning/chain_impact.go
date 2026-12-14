package learning

import (
	"fmt"
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// ImpactHop is the typed facts of one hop the pricing needs: the position transition, the capability held
// at the grant, whether it is the leak+write pair, and the red-team modifiers.
type ImpactHop struct {
	Requires, Grants Position
	Capability       Capability
	RW               bool
	Interaction      Interaction
	Config           DefaultConfig
	Visible          UserVisible
}

// ChainImpactOptions selects what the price assumes.
type ChainImpactOptions struct {
	// AllowConversion lets a non-direct objective reach (a conversion hop) count: the POTENTIAL price.
	AllowConversion bool
	// Assume replaces the typed end state (potential: code-exec at the end position; data-only route:
	// kernel R/W). nil = the last hop as typed.
	Assume *EndState
}

// ChainImpactResult is the priced outcome of a chain.
type ChainImpactResult struct {
	Objective      ImpactObjective `json:"objective,omitempty"`
	Class          ImpactClass     `json:"class,omitempty"` // the undowngraded existing class; empty once downgraded or tier D
	BaseTier       string          `json:"base_tier,omitempty"`
	Tier           string          `json:"tier,omitempty"`
	Direct         bool            `json:"direct,omitempty"`
	Route          string          `json:"route,omitempty"`
	Interaction    Interaction     `json:"interaction"`
	DefaultConfig  DefaultConfig   `json:"default_config"`
	UserVisible    UserVisible     `json:"user_visible"`
	DowngradeSteps int             `json:"downgrade_steps"`
}

// ChainImpact prices a chain: the best objective its end state reaches, from the start position, on the
// existing Gate-1 tiers, then lowered by the worst-hop interaction / user-visibility / config
// (ChainDowngradeSteps, defined once). No new dollar tiers: tier D is the floor and has no class.
//
// ChainImpactClass (position.go) remains the POSITION-ONLY span ceiling the composer uses to decide whether
// chaining adds privilege; it prices nothing.
func ChainImpact(start Position, hops []ImpactHop, opt ChainImpactOptions) ChainImpactResult {
	// The price is the best state held at ANY point along the chain: a later hop that adds nothing (a lone
	// write without its leak) never erases what an earlier hop already holds. Only the full-length state
	// takes the Assume override.
	best := chainImpactAt(start, hops, opt)
	for k := len(hops) - 1; k >= 1; k-- {
		shorter := opt
		shorter.Assume = nil
		r := chainImpactAt(start, hops[:k], shorter)
		if tierIndex(r.Tier) >= 0 && (tierIndex(best.Tier) < 0 || tierIndex(r.Tier) < tierIndex(best.Tier)) {
			best = r
		}
	}
	return best
}

func chainImpactAt(start Position, hops []ImpactHop, opt ChainImpactOptions) ChainImpactResult {
	res := ChainImpactResult{Interaction: InteractionUnknown, DefaultConfig: ConfigUnknown, UserVisible: VisibleUnknown}
	if len(hops) == 0 {
		return res
	}
	ints := make([]Interaction, len(hops))
	cfgs := make([]DefaultConfig, len(hops))
	vis := make([]UserVisible, len(hops))
	for i, h := range hops {
		ints[i], cfgs[i], vis[i] = h.Interaction, h.Config, h.Visible
	}
	res.Interaction, res.DefaultConfig, res.UserVisible = WorstInteraction(ints...), WorstDefaultConfig(cfgs...), WorstUserVisible(vis...)
	res.DowngradeSteps = ChainDowngradeSteps(res.Interaction, res.DefaultConfig, res.UserVisible)
	last := hops[len(hops)-1]
	end := EndState{Position: last.Grants, Capability: last.Capability, RW: last.RW}
	if opt.Assume != nil {
		end = *opt.Assume
	}
	bestIdx := -1
	for _, r := range ObjectivesFor(start, end) {
		if !r.Direct && !opt.AllowConversion {
			continue
		}
		tier := ObjectiveTier(start, r.Objective)
		if tier == "" {
			continue
		}
		better := bestIdx < 0 || tierIndex(tier) < tierIndex(res.BaseTier) || (tier == res.BaseTier && r.Direct && !res.Direct)
		if better {
			bestIdx = 0
			res.Objective, res.BaseTier, res.Direct, res.Route = r.Objective, tier, r.Direct, r.Route
		}
	}
	if bestIdx < 0 {
		return res
	}
	res.Tier = TierDown(res.BaseTier, res.DowngradeSteps)
	if res.DowngradeSteps == 0 {
		res.Class = ImpactClassForObjective(start, res.Objective)
	}
	return res
}

func impactHopOf(n ChainNode) ImpactHop {
	return ImpactHop{Requires: n.Requires, Grants: n.Grants, Capability: n.GrantCapability, RW: len(n.parts) > 0,
		Interaction: n.Interaction, Config: n.DefaultConfig, Visible: n.UserVisible}
}

// ChainContext is what the per-hop verdicts and pricing compare against.
type ChainContext struct {
	// TargetBuild is the newest build a hop's artifact must match ("" = unknown: the build check fails).
	TargetBuild string
	// Pivots is the catalog status on TargetBuild (missing = unverified); PivotP the Beta-prior completion
	// rate of an unverified pivot hop, updated from the verification ledger (NewChainContext).
	Pivots map[string]PivotStatus
	PivotP float64
}

// Per-hop red-team checks, in evaluation order. Each failing check yields `needs:<check>`.
const (
	CheckExcludedPatched  = "not-patched"
	CheckExcludedKilledFP = "not-killed-fp"
	CheckPosition         = "position"
	CheckCapability       = "capability"
	CheckRung             = "rung"
	CheckArtifact         = "artifact"
	CheckArtifactBuild    = "artifact-build"
	CheckSIPOn            = "sip-on"
	CheckInteraction      = "interaction"
	CheckDefaultConfig    = "default-config"
	CheckMitigation       = "mitigation"
	CheckPivot            = "pivot"
)

// HopNeed is one failing check with its concrete next action.
type HopNeed struct {
	Need   string `json:"need"` // needs:<check>
	Lead   string `json:"lead"`
	Action string `json:"action"`
}

// HopVerdict is the red-team verdict of one hop, computed ONLY from typed fields of the node.
type HopVerdict struct {
	Pass  bool      `json:"pass"`
	Needs []HopNeed `json:"needs,omitempty"`
}

func needOf(check, lead, action string) HopNeed {
	return HopNeed{Need: "needs:" + check, Lead: lead, Action: action}
}

// HopRedTeam evaluates every check for one node (a combination node is the conjunction of its members).
// It never reads notes, summaries or prose: a signal with no typed field is a failing check whose action
// is to record that field.
func HopRedTeam(n ChainNode, ctx ChainContext) HopVerdict {
	if len(n.parts) > 0 {
		v := HopVerdict{Pass: true}
		seen := map[string]bool{}
		for _, p := range n.parts {
			pv := HopRedTeam(p, ctx)
			v.Pass = v.Pass && pv.Pass
			for _, need := range pv.Needs {
				if k := need.Need + "|" + need.Lead; !seen[k] {
					seen[k] = true
					v.Needs = append(v.Needs, need)
				}
			}
		}
		return v
	}
	lead := n.LeadKey
	var needs []HopNeed
	fail := func(check, action string) { needs = append(needs, needOf(check, lead, action)) }
	switch n.Excluded {
	case ChainExcludePatched:
		fail(CheckExcludedPatched, fmt.Sprintf("%s is patched on the target build: re-open only against a build that still carries the primitive", lead))
	case ChainExcludeKilledFP:
		fail(CheckExcludedKilledFP, fmt.Sprintf("%s is a recorded killed-fp: re-verify against the disproof or drop the hop", lead))
	case "":
	default:
		fail("not-"+n.Excluded, fmt.Sprintf("%s is excluded (%s): clear the typed exclusion first", lead, n.Excluded))
	}
	if !n.typed() {
		fail(CheckPosition, fmt.Sprintf("record typed -requires and -grants for %s (observe)", lead))
	}
	if n.GrantCapability == "" || n.GrantCapability == CapabilityUnknown {
		fail(CheckCapability, fmt.Sprintf("record -grant-capability for %s (what the grant gives at %s)", lead, n.Grants))
	}
	if ips.RungRank(n.GrantRung) == 0 {
		fail(CheckRung, fmt.Sprintf("record the proven -grant-rung for %s", lead))
	}
	if n.LinkSource != ChainLinkSourceSubmitted && ImpactStageRank(n.Stage) < 2 {
		fail(CheckArtifact, fmt.Sprintf("capture a distinct-victim Gate-0 artifact for %s (stage %s)", lead, n.Stage))
	}
	if ctx.TargetBuild == "" || n.Build == "" || !strings.EqualFold(strings.TrimSpace(n.Build), strings.TrimSpace(ctx.TargetBuild)) {
		fail(CheckArtifactBuild, fmt.Sprintf("re-run the %s artifact on the newest build (%s) and observe with -build (row build %q)", lead, ctx.TargetBuild, n.Build))
	}
	// App-Sandbox/Seatbelt boundaries are SIP-independent (rulebook TL;DR #2): the check is waived there.
	if n.SIPState != SIPOn && !startSandboxed(n.Requires) {
		fail(CheckSIPOn, fmt.Sprintf("reproduce %s on the SIP-on target and record -sip-state on", lead))
	}
	if NormalizeInteraction(string(n.Interaction)) == InteractionUnknown {
		fail(CheckInteraction, fmt.Sprintf("record what the victim must do for %s (-interaction)", lead))
	}
	if NormalizeDefaultConfig(string(n.DefaultConfig)) == ConfigUnknown {
		fail(CheckDefaultConfig, fmt.Sprintf("confirm %s on a stock configuration and record -default-config", lead))
	}
	if n.Grants == PositionKernel && (n.GrantCapability == CapabilityCodeExec || ips.RungRank(n.GrantRung) >= ips.RungRank(ips.RungPCControl)) {
		if m := NormalizeMitigation(string(n.Mitigation)); m == MitigationUnknown {
			fail(CheckMitigation, fmt.Sprintf("record how %s addressed PAC/MIE (-mitigation) with the bypass artifact", lead))
		}
	}
	return HopVerdict{Pass: len(needs) == 0, Needs: needs}
}
