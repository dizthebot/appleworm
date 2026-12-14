package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// `chain candidates` / `chain gaps`: the default-open chain composer's CLI. The engine lives in
// learning/chain_candidates.go; this file only wires flags, the live exclusion rules and the report.

// refreshChainCandidates recomputes candidates, steering bonuses and gap demand from the current
// escalation rows. dryRun reads only: it writes nothing.
func refreshChainCandidates(dryRun bool) learning.ChainRefresh {
	build, ctx := chainContextNow()
	return learning.RefreshChainCandidatesCtx(learning.DefaultChainExcluder(build), ctx, time.Now().Unix(), dryRun)
}

func chainComposableNow(cs []learning.ChainCandidate) int {
	n := 0
	for _, c := range cs {
		if c.ComposableNow {
			n++
		}
	}
	return n
}

type chainCandidatesReport struct {
	learning.ChainRefresh
	ByClass map[string]int `json:"by_class"`
	// TierHistogram counts candidates per Gate-1 tier three ways: potential (every hop completes), tier (as
	// typed) and proven (only hops passing every red-team check).
	TierHistogram map[string]map[string]int `json:"tier_histogram"`
	ComposableNow int                       `json:"composable_now"`
	DemandRows    int                       `json:"demand_boosted_rows"`
	StrictFed     int                       `json:"strict_chains_fed_to_bridge_lane"`
	DryRun        bool                      `json:"dry_run"`
}

func buildChainCandidatesReport(r learning.ChainRefresh, dry bool) chainCandidatesReport {
	rep := chainCandidatesReport{ChainRefresh: r, ByClass: map[string]int{}, TierHistogram: map[string]map[string]int{"potential": {}, "tier": {}, "proven": {}}, ComposableNow: chainComposableNow(r.Candidates), DemandRows: len(r.Demand), DryRun: dry}
	for _, c := range r.Candidates {
		rep.ByClass[string(c.Impact)]++
		rep.TierHistogram["potential"][tierKey(c.PotentialTier)]++
		rep.TierHistogram["tier"][tierKey(c.Tier)]++
		rep.TierHistogram["proven"][tierKey(c.ProvenTier)]++
		if c.ComposableNow {
			rep.StrictFed++
		}
	}
	return rep
}

func tierKey(t string) string {
	if t == "" {
		return "unpriced"
	}
	return t
}

func chainLinkLabel(c learning.ChainCandidate) string {
	parts := make([]string, len(c.Links))
	for i, l := range c.Links {
		parts[i] = fmt.Sprintf("%s[%s %s>%s %s p=%.2f]", l.LeadKey, l.Stage, l.Requires, l.Grants, l.LinkSource, l.P)
	}
	return strings.Join(parts, " => ")
}

func cmdChainCandidates(args []string) {
	fs := flag.NewFlagSet("chain candidates", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the full refresh (candidates, gaps, demand plan) as JSON")
	dry := fs.Bool("dry-run", false, "recompute and report without restamping chain-demand bonuses")
	top := fs.Int("n", 10, "top chains to print")
	_ = fs.Parse(args)
	rep := buildChainCandidatesReport(refreshChainCandidates(*dry), *dry)
	if *jsonOut {
		emitJSON(rep)
		return
	}
	p := rep.Probabilities
	fmt.Printf("chain candidates: %d (composable-now %d) from %d nodes (%d typed, %d submitted/proven); dry-run=%v\n", len(rep.Candidates), rep.ComposableNow, rep.Pool, rep.Typed, rep.Submitted, rep.DryRun)
	fmt.Printf("  history (rows=%d): boundary->primitive=%.3f primitive->artifact=%.3f; excluded=%v\n", p.Rows, p.BoundaryToPrimitive, p.PrimitiveToArtifact, rep.Excluded)
	fmt.Printf("  by impact class: %v; tiers %v\n", rep.ByClass, rep.TierHistogram)
	fmt.Printf("  demand-boosted rows: %d (set=%d cleared=%d); gaps: %d\n", rep.DemandRows, rep.DemandSet, rep.DemandCleared, len(rep.Gaps))
	for i, c := range rep.Candidates {
		if i >= *top {
			break
		}
		verify := ""
		if c.NeedsHopVerification {
			verify = " needs_hop_verification"
		}
		fmt.Printf("%2d. EV=%.3f %s %s potential=%s tier=%s proven=%s objective=%s interaction=%s route=%q composable-now=%v%s\n    links: %s\n    weakest: %s (%s); next: %s\n", i+1, c.EV, c.Kind, c.Impact, c.PotentialTier, c.Tier, c.ProvenTier, c.Objective, c.Interaction, c.Route, c.ComposableNow, verify, chainLinkLabel(c), c.WeakestLead, c.WeakestRole, c.NextAction)
	}
}

func cmdChainGaps(args []string) {
	fs := flag.NewFlagSet("chain gaps", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit gap rows as JSON")
	_ = fs.Parse(args)
	r := refreshChainCandidates(true)
	if *jsonOut {
		emitJSON(r.Gaps)
		return
	}
	fmt.Printf("chain gaps: %d\n", len(r.Gaps))
	for _, g := range r.Gaps {
		fmt.Printf("  %s -> %s kind=%q victim=%q EV=%.3f blocked=%d only-excluded-providers=%v convert=%q e.g. %s\n", g.From, g.To, g.Kind, g.VictimContext, g.EV, g.BlockedChains, g.OnlyExcludedProviders, g.Convert, g.ExampleChain)
	}
}
