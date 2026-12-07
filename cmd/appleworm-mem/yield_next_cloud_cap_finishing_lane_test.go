package main

import "testing"

// RED: the cloud-cap shaping switch is a hand-maintained table. `conversion-pressure` -- the ONLY
// lane that drains the primitive -> artifact cliff (yieldNextFromFinishingLane / FinishMe) -- has no
// case, so it gets boost 0 while every other live kind gets 70-90. Cloud-cap mode is ACTIVE on the
// live host whenever claude is capped (`providers=claude:capped/...`), so the shaping pass re-sorts
// the whole queue by boost and buries the finishing lane behind ~10 lower-scored breadth rows.
// Measured on M2 2026-10-28: finish-me rank 5 -> 160 across applyCloudCapModeShaping, first finish-me
// served at rank 14 of 40, only the 1-slot floor reaching the model window.
func TestCloudCapModeBoostCoversTheFinishingLane(t *testing.T) {
	boost := cloudCapModeBoost(yieldNextItem{Kind: yieldQueueKindConversionPressure})
	if boost <= 0 {
		t.Fatalf("finishing lane (conversion-pressure) must be covered by the cloud-cap boost table, got %d", boost)
	}
	// It outranks the variant tier in actionability (named-victim finish-me ~263 vs variant ~183),
	// so under a cap it must not be sorted behind that tier wholesale.
	if variantBoost := cloudCapModeBoost(yieldNextItem{Kind: yieldQueueKindVariantDiff}); boost < variantBoost {
		t.Fatalf("finishing lane boost %d must be >= the variant tier %d it outranks", boost, variantBoost)
	}
}

// Behavioral: live-shaped queue. A finish-me row (named victim, ~263 actionability) sits behind
// variant-diff/triage (183-204) and package-repair (180) once cloud-cap shaping runs, because those
// carry a boost and the finishing lane carried none. After the fix the finish-me row stays in the
// front window ahead of the boosted breadth rows.
func TestCloudCapShapingKeepsTheFinishingLaneInFront(t *testing.T) {
	finish := yieldNextItem{
		Kind: yieldQueueKindConversionPressure, Priority: 85, LeadKey: "xpc-sysdiagnosed-auth-bypass",
		Stage: "primitive", FinishMe: true, FinishVictim: "S10sysdiagnosed.RemoteInterface",
		CandidateVictim: "privileged-daemon", BoundaryKind: "xpc-mach-service",
		RewardCeilingUSD: 100000, NextCommand: "./bin/appleworm-mem workspace -lead xpc-sysdiagnosed-auth-bypass -json",
	}
	items := []yieldNextItem{finish}
	// the live breadth rows that outrank it today, at their real priorities
	for _, b := range []yieldNextItem{
		{Kind: yieldQueueKindVariantDiff, Priority: 204, LeadKey: "apple-cve-x-kernel", RewardCeilingUSD: 500000, Stage: "leaf-attribution", Status: "changed-leaf-required"},
		{Kind: yieldQueueKindVariantTriage, Priority: 184, LeadKey: "apple-cve-y-spotlight", RewardCeilingUSD: 100000, Stage: "diffed"},
		{Kind: yieldQueueKindVariantTriage, Priority: 182, LeadKey: "apple-cve-z-fontparser", RewardCeilingUSD: 100000, Stage: "diffed"},
		{Kind: yieldQueueKindVariantDiff, Priority: 189, LeadKey: "apple-cve-w-bom", RewardCeilingUSD: 50000, Stage: "leaf-attribution", Status: "changed-leaf-required"},
		{Kind: yieldQueueKindPackageRepair, Priority: 180, LeadKey: "submissions/1793164298-sharingd", RewardCeilingUSD: 1000000, Status: "draft"},
		{Kind: yieldQueueKindVariantDiff, Priority: 183, LeadKey: "apple-cve-v-bluetooth", RewardCeilingUSD: 50000, Stage: "leaf-attribution", Status: "changed-leaf-required"},
	} {
		items = append(items, b)
	}
	// sanity: the finish-me row genuinely outranks the breadth rows on actionability
	if yieldNextActionabilityScore(items[0]) <= yieldNextActionabilityScore(items[1]) {
		t.Fatalf("fixture wrong: finish-me score %d must beat breadth score %d",
			yieldNextActionabilityScore(items[0]), yieldNextActionabilityScore(items[1]))
	}
	shaped := applyCloudCapModeShaping(items)
	if shaped[0].Kind != yieldQueueKindConversionPressure {
		kinds := make([]string, 0, len(shaped))
		for _, it := range shaped {
			kinds = append(kinds, it.Kind)
		}
		t.Fatalf("cloud-cap shaping buried the cliff-draining finishing lane: got order %v", kinds)
	}
}

// RED #2: the FINAL fronting pass, promoteYieldNextOutputConversionFront, hard-inserts its best
// candidate at index 0. Its candidate gate excludes the finishing lane (finished primitives sit at
// priority 85, the gate wants >= 100), so a score-164 impact-upgrade row is fronted ABOVE a score-288
// finish-me row that yieldNextItemRanksAhead says should lead. Measured live 2026-10-28: at the model
// window (n=6) the front row was impact-upgrade(164) while the finish-me row(288) sat at rank 4.
func TestOutputConversionFrontAdmitsTheFinishingLane(t *testing.T) {
	finish := yieldNextItem{
		Kind: yieldQueueKindConversionPressure, Priority: 85, LeadKey: "xpc-sysdiagnosed-auth-bypass",
		Stage: "primitive", FinishMe: true, FinishVictim: "S10sysdiagnosed.RemoteInterface",
		CandidateVictim: "privileged-daemon", BoundaryKind: "xpc-mach-service",
		RewardCeilingUSD: 100000, NextCommand: "./bin/appleworm-mem workspace -lead xpc-sysdiagnosed-auth-bypass -json",
	}
	if !yieldNextOutputConversionFrontCandidate(finish) {
		t.Fatalf("a typed finish-me row (the cliff-draining output-conversion lane) must be a front candidate")
	}
	impact := yieldNextItem{Kind: yieldQueueKindImpactUpgrade, Priority: 82, LeadKey: "research-intel-safari-tcc", RewardCeilingUSD: 100000}
	if yieldNextActionabilityScore(finish) <= yieldNextActionabilityScore(impact) {
		t.Fatalf("fixture wrong: finish-me must outrank the impact-upgrade row")
	}
	items := []yieldNextItem{impact, finish, {Kind: yieldQueueKindVariantDiff, Priority: 183, LeadKey: "d", RewardCeilingUSD: 50000}}
	got := promoteYieldNextOutputConversionFront(items, 3)
	if got[0].Kind != yieldQueueKindConversionPressure {
		t.Fatalf("the higher-scored finishing lane must win the output-conversion front, got %s", got[0].Kind)
	}
}
