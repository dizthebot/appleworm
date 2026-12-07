package learning

import (
	"testing"
	"time"
)

func TestPreparedInterventionOutcomesPreserveScopeMatching(t *testing.T) {
	events := []OutcomeEvent{
		{Surface: "sideeffect:tcc", Reward: 5},
		{Surface: "custom-helper-alpha", Class: "entitlement-confused-deputy", Reward: 3},
		{Surface: "unrelated-codec", Reward: -0.25},
	}
	prepared := prepareInterventionOutcomes(events)

	if got := scopedTrendFromPrepared(prepared, 0, "tcc/sandbox-data"); got.N != 1 || got.MeanReward != 5 {
		t.Fatalf("derived-class scope mismatch: %+v", got)
	}
	if got := scopedTrendFromPrepared(prepared, 0, "entitlement-confused-deputy"); got.N != 1 || got.MeanReward != 3 {
		t.Fatalf("explicit-class scope mismatch: %+v", got)
	}
	if got := scopedTrendFromPrepared(prepared, 0, "helper-alpha"); got.N != 1 || got.MeanReward != 3 {
		t.Fatalf("surface-substring scope mismatch: %+v", got)
	}
	if got := scopedTrendFromPrepared(prepared, 0, "missing-neighbor"); got.N != 0 {
		t.Fatalf("unrelated neighboring scope must remain excluded: %+v", got)
	}
}

func TestInterventionEffectiveness(t *testing.T) {
	SetDataRoot(t.TempDir())
	iv := RecordIntervention("skill", "refined image-codec trigger to force full decode", 0)
	if iv.Tier != "skill" {
		t.Fatalf("tier=%s want skill", iv.Tier)
	}
	// After the change: enough strong in-scope outcomes to cross the min-N gate and lift the mean.
	for i := 0; i < interventionMinN; i++ {
		RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "crashed", Novel: true, FAR: "0x12340000"})
	}
	out := JudgeInterventions()
	if out == "" || indexOf(out, "-> HELPED") < 0 {
		t.Fatalf("expected HELPED verdict, got: %q", out)
	}
}

func TestInterventionNoHelp(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordIntervention("soft", "tweaked nothing useful", 0)
	for i := 0; i < interventionMinN; i++ {
		RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "parsed"})
	}
	out := JudgeInterventions()
	if indexOf(out, "-> NO-HELP") < 0 {
		t.Fatalf("expected NO-HELP verdict, got: %q", out)
	}
}

func TestValidateInterventionScopeRejectsRepeatedNoHelpButAllowsNarrowerScope(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordInterventionScoped("loop", "broad variant routing change", "variant-map", 0, 0)
	for i := 0; i < interventionMinN; i++ {
		RecordOutcome(AttemptResult{Surface: "variant-map", Strategy: "mapping", Outcome: "parsed"})
	}
	RecordInterventionScoped("loop", "newer unmeasured retry", "variant-map", 0, time.Now().Unix()+10)

	if err := ValidateInterventionScope("variant-map"); err == nil {
		t.Fatal("expected an exact repeated NO-HELP scope to be rejected even when a newer PENDING row exists")
	}
	if err := ValidateInterventionScope("variant-map/sonoma-input-coverage"); err != nil {
		t.Fatalf("a narrower scope must remain admissible: %v", err)
	}
}

// TestInterventionPendingBelowMinN locks that a verdict is withheld until enough in-scope attempts
// accrue — one lucky outcome can no longer flip the judgement (the old noise-driven attribution bug).
func TestInterventionPendingBelowMinN(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordIntervention("soft", "change with too few samples", 0)
	RecordOutcome(AttemptResult{Surface: "s", Strategy: "x", Outcome: "crashed", Novel: true, FAR: "0x12340000"})
	out := JudgeInterventions()
	if indexOf(out, "-> PENDING") < 0 {
		t.Fatalf("expected PENDING below min-N, got: %q", out)
	}
	if indexOf(out, "-> HELPED") >= 0 {
		t.Fatalf("a single outcome must not produce HELPED, got: %q", out)
	}
}

// TestInterventionScopedAttribution locks causality: outcomes OUTSIDE the change's scope must not be
// credited to it. A tcc-scoped change stays PENDING while only unrelated memcorrupt outcomes accrue,
// and only turns HELPED once in-scope tcc outcomes arrive.
func TestInterventionScopedAttribution(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordInterventionScoped("skill", "sharpen tcc sandbox-data recall", "tcc/sandbox-data", 0, 0)
	// Unrelated class churns — must NOT be attributed to the tcc-scoped change.
	for i := 0; i < interventionMinN+2; i++ {
		RecordOutcome(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x12340000"})
	}
	if out := JudgeInterventions(); indexOf(out, "-> PENDING") < 0 {
		t.Fatalf("out-of-scope outcomes must leave the tcc change PENDING, got: %q", out)
	}
	// Now in-scope tcc outcomes arrive.
	for i := 0; i < interventionMinN; i++ {
		RecordOutcome(AttemptResult{Surface: "sideeffect:tcc", Strategy: "mdq", Outcome: "leaked", Novel: true})
	}
	if out := JudgeInterventions(); indexOf(out, "-> HELPED") < 0 {
		t.Fatalf("in-scope tcc outcomes must credit the tcc change, got: %q", out)
	}
}
