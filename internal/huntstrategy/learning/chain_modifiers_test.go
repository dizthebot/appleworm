package learning

import "testing"

func TestRedTeamModifierEnumsClosedAndUnknownDefault(t *testing.T) {
	if got := InteractionVocabulary(); got != "none|preview|one-click|multi-step|physical|unknown" {
		t.Fatalf("interaction vocab: %s", got)
	}
	if got := DefaultConfigVocabulary(); got != "default|non-default|unknown" {
		t.Fatalf("config vocab: %s", got)
	}
	if got := UserVisibleVocabulary(); got != "silent|notification|approval-prompt|unknown" {
		t.Fatalf("visible vocab: %s", got)
	}
	if len(Deliveries()) != 18 || Deliveries()[len(Deliveries())-1] != DeliveryUnknown {
		t.Fatalf("delivery enum must have 18 values ending in unknown: %v", Deliveries())
	}
	if _, ok := ParseInteraction("two-click"); ok {
		t.Fatal("off-enum interaction must not parse")
	}
	if i, ok := ParseInteraction(""); ok || i != InteractionUnknown {
		t.Fatal("empty is unknown, not a recorded value")
	}
	if NormalizeInteraction("") != InteractionUnknown || NormalizeDefaultConfig("") != ConfigUnknown || NormalizeUserVisible("") != VisibleUnknown {
		t.Fatal("untyped normalizes to unknown")
	}
}

func TestChainDowngradeStepsDefinedOnce(t *testing.T) {
	cases := []struct {
		i    Interaction
		c    DefaultConfig
		v    UserVisible
		want int
	}{
		{InteractionNone, ConfigDefault, VisibleSilent, 0},
		{InteractionPreview, ConfigDefault, VisibleSilent, 1},
		{InteractionOneClick, ConfigDefault, VisibleNotification, 1},
		{InteractionMultiStep, ConfigDefault, VisibleSilent, 2},
		{InteractionNone, ConfigDefault, VisibleApprovalPrompt, 2},
		{InteractionOneClick, ConfigDefault, VisibleApprovalPrompt, 2},
		{InteractionNone, ConfigNonDefault, VisibleSilent, 1},
		{InteractionMultiStep, ConfigNonDefault, VisibleSilent, 3},
		{InteractionUnknown, ConfigDefault, VisibleUnknown, 1},
		{InteractionUnknown, ConfigUnknown, VisibleUnknown, 1},
	}
	for _, c := range cases {
		if got := ChainDowngradeSteps(c.i, c.c, c.v); got != c.want {
			t.Fatalf("steps(%s,%s,%s)=%d want %d", c.i, c.c, c.v, got, c.want)
		}
	}
}

func TestWorstHopModifiers(t *testing.T) {
	if got := WorstInteraction(InteractionNone, InteractionMultiStep, InteractionPreview); got != InteractionMultiStep {
		t.Fatalf("worst interaction: %s", got)
	}
	if got := WorstInteraction(InteractionOneClick, InteractionUnknown); got != InteractionUnknown {
		t.Fatalf("unknown must surface over a known equal-cost value: %s", got)
	}
	if got := WorstDefaultConfig(ConfigDefault, ConfigNonDefault, ConfigUnknown); got != ConfigNonDefault {
		t.Fatalf("worst config: %s", got)
	}
	if got := WorstUserVisible(VisibleSilent, VisibleApprovalPrompt); got != VisibleApprovalPrompt {
		t.Fatalf("worst visible: %s", got)
	}
	if WorstInteraction() != InteractionUnknown {
		t.Fatal("no hops = unknown")
	}
}
