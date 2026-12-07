package main

import (
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// TestYieldNextFlagCapableWinsGenuineTie pins crit-steer Phase 2: when two leads
// tie on actionability score, priority, and reward ceiling, the flag-capable
// (crit-tier) lead ranks ahead of flag-incapable codec work — and the tie-break
// never inverts a higher primary key.
func TestYieldNextFlagCapableWinsGenuineTie(t *testing.T) {
	// Hermetic empty ledger: both classes get verdict term 0 so the rows tie on
	// actionability score, isolating the Phase-2 tie-break.
	learning.SetDataRoot(filepath.Join(t.TempDir(), "data", "learning"))

	base := yieldNextItem{
		Kind:             "high-reward-lead",
		Priority:         90,
		RewardCeilingUSD: 250000,
		Stage:            "primitive",
		Why:              "tie-break fixture",
	}
	flag := base
	flag.Skill = "kernel-memory-corruption"
	flag.LeadKey = "research-intel-kernel-memory-corruption-tie"
	codec := base
	codec.Skill = "memory-safety-codec"
	codec.LeadKey = "research-intel-memory-safety-codec-tie"

	if !yieldNextItemFlagCapable(flag) {
		t.Fatal("kernel-memory-corruption must be flag-capable")
	}
	if yieldNextItemFlagCapable(codec) {
		t.Fatal("memory-safety-codec must not be flag-capable")
	}
	if !yieldNextItemRanksAhead(flag, codec) {
		t.Fatal("flag-capable lead should win a genuine tie against codec lead")
	}
	if yieldNextItemRanksAhead(codec, flag) {
		t.Fatal("tie-break must be antisymmetric: codec must not outrank flag-capable in a tie")
	}

	// Inversion guards: the tie-break must never override a higher primary key.
	rich := codec
	rich.RewardCeilingUSD = 1000000
	if yieldNextItemRanksAhead(flag, rich) {
		t.Fatal("tie-break must not invert a higher reward ceiling")
	}
	hiPrio := codec
	hiPrio.Priority = 200
	if yieldNextItemRanksAhead(flag, hiPrio) {
		t.Fatal("tie-break must not invert a higher priority")
	}
}
