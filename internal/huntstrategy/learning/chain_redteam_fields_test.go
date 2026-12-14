package learning

import "testing"

func TestApplyHunterRedTeamFieldsClosedVocabOnly(t *testing.T) {
	var e Escalation
	ok := applyHunterPositions(&e, AttemptResult{Interaction: "one-click", DefaultConfig: "default", UserVisible: "notification",
		Delivery: "quicklook", SIPState: "on", Mitigation: "pac-bypassed"})
	if !ok || e.Interaction != "one-click" || e.DefaultConfig != "default" || e.UserVisible != "notification" ||
		e.Delivery != "quicklook" || e.SIPState != "on" || e.Mitigation != "pac-bypassed" {
		t.Fatalf("typed red-team fields must land on the row: ok=%v %+v", ok, e)
	}
	var f Escalation
	if applyHunterPositions(&f, AttemptResult{Interaction: "two-click", Delivery: "carrier-pigeon", SIPState: "unknown"}) || f.Interaction != "" || f.Delivery != "" || f.SIPState != "" {
		t.Fatalf("off-enum and unknown values must never be stored: %+v", f)
	}
	if !attemptHasStructuredIdentity(AttemptResult{Delivery: "airdrop"}) {
		t.Fatal("a delivery-only observation is structured identity")
	}
}
