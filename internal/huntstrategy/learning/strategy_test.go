package learning

import (
	"math/rand"
	"testing"
)

func TestUpdateAndRank(t *testing.T) {
	SetDataRoot(t.TempDir())
	UpdateStrategy("fuzz:exr", "structure", 5, true)
	UpdateStrategy("fuzz:exr", "structure", 1, true)
	UpdateStrategy("fuzz:exr", "blind", -0.25, false)
	r := RankStrategies("fuzz:exr")
	if len(r) != 2 {
		t.Fatalf("arms=%d want 2", len(r))
	}
	if r[0].Strategy != "structure" {
		t.Fatalf("best=%s want structure", r[0].Strategy)
	}
	if r[0].MeanReward != 3.0 {
		t.Fatalf("mean=%v want 3.0", r[0].MeanReward)
	}
}

func TestRebuildStrategyFromOutcomesSkipsPreTargetBlocked(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{
		Surface:             "Siri / Spotlight lockstate observer",
		Strategy:            "observer-contract-repair",
		Outcome:             "hold",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	RecordOutcome(AttemptResult{
		Surface:  "WebKit",
		Strategy: "variant-diff",
		Outcome:  "hold",
		Note:     "failure_class=transient-infra failure_subtype=tart-vm TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0 GATE0_ARTIFACT=NONE",
	})
	RecordOutcome(AttemptResult{
		Surface:             "Siri / Spotlight lockstate observer",
		Strategy:            "runtime-reached",
		Outcome:             "hold",
		Primitive:           "runtime-reached primitive", // typed runtime-positive: credits RewardHold
		PreTargetBlocked:    false,
		PreTargetBlockedSet: true,
	})

	if n := RebuildStrategyFromOutcomes(); n != 1 {
		t.Fatalf("rebuilt arms=%d want 1", n)
	}
	r := RankStrategies("Siri / Spotlight lockstate observer")
	if len(r) != 1 {
		t.Fatalf("arms=%d want 1: %#v", len(r), r)
	}
	if r[0].Strategy != "runtime-reached" || r[0].Attempts != 1 || r[0].MeanReward != RewardHold {
		t.Fatalf("bad rebuilt strategy arm: %#v", r[0])
	}
}

func TestPickStrategyExploit(t *testing.T) {
	SetDataRoot(t.TempDir())
	UpdateStrategy("s", "good", 5, true)
	UpdateStrategy("s", "bad", -1, false)
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 5; i++ {
		if got := PickStrategy("s", []string{"good", "bad"}, 0, rng); got != "good" {
			t.Fatalf("exploit picked %s want good", got)
		}
	}
}

func TestPickStrategyExploreUntried(t *testing.T) {
	SetDataRoot(t.TempDir())
	UpdateStrategy("s", "known", 5, true)
	rng := rand.New(rand.NewSource(2))
	// epsilon 1 => always explore => prefer the untried candidate
	if got := PickStrategy("s", []string{"known", "fresh"}, 1, rng); got != "fresh" {
		t.Fatalf("explore picked %s want fresh (untried)", got)
	}
}

func TestPickStrategyEmpty(t *testing.T) {
	SetDataRoot(t.TempDir())
	if got := PickStrategy("s", nil, 0.5, rand.New(rand.NewSource(1))); got != "" {
		t.Fatalf("empty candidates returned %q want empty", got)
	}
}

func TestTopArms(t *testing.T) {
	SetDataRoot(t.TempDir())
	UpdateStrategy("a", "s1", 5, true)
	UpdateStrategy("b", "s2", 1, false)
	UpdateStrategy("c", "s3", -1, false)
	top := TopArms(2)
	if len(top) != 2 {
		t.Fatalf("got %d arms want 2", len(top))
	}
	if top[0].Surface != "a" {
		t.Fatalf("top arm=%s want a (highest mean)", top[0].Surface)
	}
}

// TestCanonicalRunKeyFoldsRunIdentityKeepsSemanticDigits is the paired adversarial test for the
// bandit arm-identity defect: a loop that re-mints the SAME strategy with a per-cycle counter
// ("sipon-1055-...", "...-replay-cycle35") minted a FRESH arm every run. Every such arm stays at
// attempts=1, so UCB (which scores an untried arm 1e9) re-treads it forever and its mean is frozen
// at the first observation.
//
// RED edge: run-identity segments must fold to one arm.
// GREEN/opposite edge: semantically distinct strategies, and short digit segments that are real
// parameters (slot counts, version triples), must NOT fold.
func TestCanonicalRunKeyFoldsRunIdentityKeepsSemanticDigits(t *testing.T) {
	folds := []struct{ a, b string }{
		{"sharedfilelistd-casefold-current-build-replay", "sharedfilelistd-casefold-current-build-replay-cycle35"},
		{"sharedfilelistd-casefold-current-build-replay-cycle41", "sharedfilelistd-casefold-current-build-replay-cycle35"},
		{"variant-diff-run7", "variant-diff-run12"},
		{"a-iter3-b", "a-iteration99-b"},
	}
	for _, f := range folds {
		if canonicalRunKey(f.a) != canonicalRunKey(f.b) {
			t.Fatalf("expected run-identity fold: %q -> %q vs %q -> %q", f.a, canonicalRunKey(f.a), f.b, canonicalRunKey(f.b))
		}
	}

	distinct := []struct{ a, b string }{
		// Bare numeric segments are experiment parameters unless they label themselves as run
		// identity. The live SMB ledger uses 1055..1066 as response lengths with different leak
		// sizes, so folding them would merge distinct observations and corrupt UCB feedback.
		{"sipon-1055-twelve-byte-boundary-leak", "sipon-1099-twelve-byte-boundary-leak"},
		{"sipon-twelve-byte-boundary-leak", "sipon-eleven-byte-boundary-leak"},
		{"groom-96-slots", "groom-97-slots"},
		{"apple-cve-cve-2026-28943-macos-14-8-7-iohidfamily", "apple-cve-cve-2026-28944-macos-14-8-7-iohidfamily"},
		{"messageid2000-confusion", "messageid2001-confusion"},
		{"poc_biome8-replay", "poc_biome9-replay"},
	}
	for _, d := range distinct {
		if canonicalRunKey(d.a) == canonicalRunKey(d.b) {
			t.Fatalf("false arm collision: %q and %q both canonicalize to %q", d.a, d.b, canonicalRunKey(d.a))
		}
	}

	// A strategy with no run-identity segment must be returned byte-identical, so the live
	// 1037-arm ledger does not re-key.
	for _, s := range []string{"structure", "trust-boundary-audit", "variant-diff", "groom-96-slots", "apple-cve-cve-2026-28943-macos-14-8-7-iohidfamily", ""} {
		if got := canonicalRunKey(s); got != s {
			t.Fatalf("canonicalRunKey rewrote a run-identity-free strategy: %q -> %q", s, got)
		}
	}
}

func TestUpdateStrategyFoldsPerCycleAliasesIntoOneArm(t *testing.T) {
	SetDataRoot(t.TempDir())

	UpdateStrategy("sharedfilelistd", "casefold-current-build-replay-cycle28", 5, true)
	UpdateStrategy("sharedfilelistd", "casefold-current-build-replay-cycle35", 5, true)
	UpdateStrategy("sharedfilelistd", "casefold-current-build-replay-cycle41", 5, true)
	// Opposite edge: a genuinely different experiment on the same surface stays its own arm.
	UpdateStrategy("sharedfilelistd", "casefold-write-differential", -1, false)

	r := RankStrategies("sharedfilelistd")
	if len(r) != 2 {
		t.Fatalf("arms=%d want 2: %#v", len(r), r)
	}
	var folded *StratStat
	for i := range r {
		if r[i].Strategy == "casefold-current-build-replay" {
			folded = &r[i]
		}
	}
	if folded == nil {
		t.Fatalf("no canonical folded arm: %#v", r)
	}
	if folded.Attempts != 3 {
		t.Fatalf("folded attempts=%d want 3 (three per-cycle aliases = one arm): %#v", folded.Attempts, folded)
	}
	if folded.Crashes != 3 {
		t.Fatalf("folded crashes=%d want 3: %#v", folded.Crashes, folded)
	}
}
