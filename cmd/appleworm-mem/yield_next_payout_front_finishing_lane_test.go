package main

import "testing"

// The payout-front kind tables (yieldNextHighPayoutFrontCandidate / yieldNextConcretePayoutFrontCandidate) are
// hand-maintained lists of the kinds that count as payout work. They list every breadth peer (high-reward-lead,
// chain-upgrade, variant-diff, ...) but had no conversion-pressure case, so the finishing lane -- the only lane
// draining the primitive -> distinct-victim artifact cliff -- was never a payout candidate. Same defect class as
// cloudCapModeBoost and the output-conversion front (77274a43): the lane is admitted by its typed FinishMe marker,
// never by priority (finish-me rows sit at ~85).
func payoutFrontFinishMeRow() yieldNextItem {
	return yieldNextItem{
		Kind: yieldQueueKindConversionPressure, Priority: 85, LeadKey: "xpc-sysdiagnosed-auth-bypass",
		Stage: "primitive", FinishMe: true, FinishVictim: "S10sysdiagnosed.RemoteInterface",
		CandidateVictim: "privileged-daemon", BoundaryKind: "xpc-mach-service",
		RewardCeilingUSD: 100000,
		NextCommand:      "./bin/appleworm-mem workspace -lead xpc-sysdiagnosed-auth-bypass -json",
	}
}

func TestPayoutFrontCandidatesAdmitTheFinishingLane(t *testing.T) {
	finish := payoutFrontFinishMeRow()
	if finish.ConversionContract != nil {
		t.Fatalf("fixture must stay contract-less so the kind table, not the contract shortcut, decides: %+v", finish)
	}
	if !yieldNextHighPayoutFrontCandidate(finish) {
		t.Fatalf("a named-victim finish-me row must be a high-payout front candidate like its breadth peers: %+v", finish)
	}
	if !yieldNextConcretePayoutFrontCandidate(finish) {
		t.Fatalf("a named-victim finish-me row must be a concrete-payout front candidate: %+v", finish)
	}
	// Admission keys off the typed marker: the same kind without a named victim earns nothing.
	victimless := finish
	victimless.FinishVictim = ""
	if yieldNextHighPayoutFrontCandidate(victimless) || yieldNextConcretePayoutFrontCandidate(victimless) {
		t.Fatalf("a finishing-lane row with no named victim must not become payout front work: %+v", victimless)
	}
}

// Behavioral: with deferrable contextual work at the front, the payout promotion pass fronted the first
// payout row in the window. The finish-me row ranked above the variant-diff row, but only the variant-diff row
// counted as payout, so the pass jumped it over the cliff-draining lane.
func TestPayoutPromotionFrontsTheFinishingLaneOverDeferrableWork(t *testing.T) {
	scout := yieldNextItem{Kind: yieldQueueKindZeroClickScout, Priority: 220, LeadKey: "yield:zero-click-scout:imessage", RewardCeilingUSD: 1000000}
	finish := payoutFrontFinishMeRow()
	variant := yieldNextItem{Kind: yieldQueueKindVariantDiff, Priority: 150, LeadKey: "apple-cve-x-kernel", RewardCeilingUSD: 500000, Stage: "diffed"}
	if !yieldNextDeferrableFrontWork(scout) {
		t.Fatalf("fixture front must be deferrable contextual work: %+v", scout)
	}
	got := promoteYieldNextPayoutAheadOfDeferrableWork([]yieldNextItem{scout, finish, variant}, 3)
	if got[0].LeadKey != finish.LeadKey {
		order := []string{}
		for _, item := range got {
			order = append(order, item.Kind+":"+item.LeadKey)
		}
		t.Fatalf("payout promotion must front the higher-ranked finish-me row, got %v", order)
	}
}
