package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func repoRootTestPath(parts ...string) string {
	return filepath.Join(append([]string{"..", ".."}, parts...)...)
}

func TestYieldLaneMatchAvoidsBLESubstring(t *testing.T) {
	lane := yieldLane{
		ID:               "wireless",
		RewardCeilingUSD: 1000000,
		MatchAny:         []string{"ble", "awdl"},
	}
	if score := yieldLaneMatchScore("possible vulnerable service", lane); score != 0 {
		t.Fatalf("score=%d, want no BLE substring match", score)
	}
	if score := yieldLaneMatchScore("AWDL BLE proximity frame", lane); score == 0 {
		t.Fatal("expected wireless lane match")
	}
}

func TestRankYieldLanesPrefersSpecificHighRewardLane(t *testing.T) {
	lanes := []yieldLane{
		{ID: "gatekeeper", RewardCeilingUSD: 100000, MatchAny: []string{"gatekeeper", "quarantine"}},
		{ID: "generic", RewardCeilingUSD: 0, MatchAny: []string{"launchservices"}},
	}
	rows := rankYieldLanes("Safari quarantine Gatekeeper LaunchServices bypass", lanes, 0)
	if len(rows) != 2 {
		t.Fatalf("rows=%d, want 2", len(rows))
	}
	if rows[0].LaneID != "gatekeeper" {
		t.Fatalf("top lane=%q, want gatekeeper", rows[0].LaneID)
	}
}

func TestTargetFlagPlanForKernelAndTCC(t *testing.T) {
	kernel := targetFlagPlanForText("kernel task-port arbitrary write")
	if !kernel.Applies || kernel.Family != "kernel" {
		t.Fatalf("kernel plan=%+v", kernel)
	}
	tcc := targetFlagPlanForText("TCC.db write from sandboxed app")
	if !tcc.Applies || tcc.Family != "tcc" {
		t.Fatalf("tcc plan=%+v", tcc)
	}
	browser := targetFlagPlanForText("Safari WebContent JSC browser sandbox escape")
	if !browser.Applies || browser.Family != "browser" {
		t.Fatalf("browser plan=%+v", browser)
	}
	safariOnly := targetFlagPlanForText("Safari bookmark configuration import")
	if safariOnly.Applies {
		t.Fatalf("incidental Safari should not be flag-applicable: %+v", safariOnly)
	}
	none := targetFlagPlanForText("read-only path metadata")
	if none.Applies {
		t.Fatalf("metadata should not be flag-applicable: %+v", none)
	}
}

func TestYieldScoreBlocksStaticLowCeiling(t *testing.T) {
	score := scoreYieldCandidate("macOS TCC metadata path leak static-only same-process")
	if !score.PackageBlock {
		t.Fatalf("score should block package: %+v", score)
	}
	if score.Score >= 40 {
		t.Fatalf("score=%d, want low score", score.Score)
	}
	if !strings.Contains(score.NextUpgrade, "protected bytes") {
		t.Fatalf("upgrade=%q, want protected bytes path", score.NextUpgrade)
	}
}

func TestYieldScoreRewardsStrongArtifact(t *testing.T) {
	score := scoreYieldCandidate("kernel Target-Flag distinct victim readback beta Lockdown")
	if score.Score < 85 {
		t.Fatalf("score=%d, want package candidate: %+v", score.Score, score)
	}
	if score.PackageBlock {
		t.Fatalf("strong score should not package-block: %+v", score)
	}
}

func TestYieldScoreDoesNotTreatRootLPEPathWordingAsMetadataOnly(t *testing.T) {
	score := scoreYieldCandidate(`One-line max impact: macOS Local privilege escalation, standard user to root code execution.
Distinct root-privileged victim process follows attacker-controlled ancestor path from a filesystem location and writes an attacker-authored LaunchDaemon into /Library/LaunchDaemons.
Denied baseline: direct write fails EPERM; installer writes the file as root and launchd runs the supplied command as uid=0.
No privacy permissions needed; this is a userland confused-deputy arbitrary-file-write logic bug.
Duplicate check: CLEAR; not submitted.`)
	if score.PackageBlock {
		t.Fatalf("root LPE package should not be blocked by incidental path/duplicate wording: %+v", score)
	}
	if strings.Contains(score.NextUpgrade, "metadata/path/history") {
		t.Fatalf("upgrade=%q, want non-metadata upgrade for root LPE path wording", score.NextUpgrade)
	}
}

func TestTargetFlagPlanTreatsRootLPEAsCommpageUser(t *testing.T) {
	plan := targetFlagPlanForText(`1783718139 PackageKit Local privilege escalation to root code execution.
Target Flag required: capture exploit-created root execution path or record FLAG_NOT_CAPTURED=hard_wall.`)
	if !plan.Applies || plan.Family != "commpage-user" {
		t.Fatalf("root LPE must require commpage-user Target Flag, got %+v", plan)
	}
	joined := strings.Join(plan.Required, " ")
	if !strings.Contains(joined, "privileged userspace execution path") || !strings.Contains(joined, "FLAG_NOT_CAPTURED=hard_wall") {
		t.Fatalf("root LPE Target Flag plan missing required evidence/hard-wall gates: %+v", plan)
	}
	if plan.NextCommand == "" {
		t.Fatalf("applicable Target Flag plan must provide next command: %+v", plan)
	}
}

func TestTargetFlagPlanKeepsReadOnlyDisclosureNotApplicable(t *testing.T) {
	plan := targetFlagPlanForText("App Sandbox read-only protected file disclosure; Target Flag not applicable because no TCC.db mutation")
	if plan.Applies || plan.Family != "not-applicable" {
		t.Fatalf("read-only disclosure should remain not-applicable, got %+v", plan)
	}
}

func TestYieldScoreTreatsPreciseLocationAsTCCClaim(t *testing.T) {
	score := scoreYieldCandidate("macOS sandbox precise location readback without target flag")
	found := false
	for _, down := range score.Downs {
		if strings.Contains(down, "TCC without Target Flag") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected precise location to remain TCC-classed, got %+v", score)
	}
}

func TestYieldScoreAcceptsTargetFlagNotApplicableDisposition(t *testing.T) {
	score := scoreYieldCandidate("macOS App Sandbox prior-content readback with denied baseline; Target Flag not applicable to read-only file disclosure")
	for _, down := range score.Downs {
		if strings.Contains(down, "TCC without Target Flag") {
			t.Fatalf("target flag not-applicable disposition should suppress TCC low-ceiling penalty: %+v", score)
		}
	}
}

func TestYieldScoreRecognizesNetworkExtensionConfigLeak(t *testing.T) {
	score := scoreYieldCandidate("Sandboxed app reads every other app's VPN configuration through nehelper CacheManager, no entitlement, no VPN capability, no prompt. The documented NetworkExtension API returns zero configurations; leaked match-domains and included-routes map internal network topology.")
	if score.PackageBlock {
		t.Fatalf("NetworkExtension/VPN config disclosure should be package-candidate, got %+v", score)
	}
	found := false
	for _, up := range score.Ups {
		if strings.Contains(up, "NetworkExtension/VPN") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected NetworkExtension/VPN score reason, got %+v", score)
	}
}

func TestYieldScoreStillRoutesActualMetadataLeakToProtectedData(t *testing.T) {
	score := scoreYieldCandidate("macOS app sandbox metadata path leak and history leak only; no protected bytes yet")
	if !score.PackageBlock {
		t.Fatalf("metadata-only package should block pending higher-impact proof: %+v", score)
	}
	if !strings.Contains(score.NextUpgrade, "metadata/path/history") {
		t.Fatalf("upgrade=%q, want metadata protected-data upgrade", score.NextUpgrade)
	}
}

func TestYieldScorePenalizesActualDuplicateDisposition(t *testing.T) {
	score := scoreYieldCandidate("strong distinct victim readback but duplicate of older already submitted report; do not submit")
	found := false
	for _, down := range score.Downs {
		if strings.Contains(down, "duplicate/submitted/rejected") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected duplicate/submitted/rejected downscore, got %+v", score)
	}
}

func TestYieldScoreRecognizesHyphenatedSandboxBoundaryProof(t *testing.T) {
	score := scoreYieldCandidate("macOS App Sandbox backupd: SIP DISABLED host, no TCC permissions; denied direct-attach baseline, Distinct-victim proof shows root backupd/diskarbitrationd act on attacker path, runtime artifact fs_usage.log")
	if score.PackageBlock {
		t.Fatalf("score should not package-block complete sandbox boundary proof: %+v", score)
	}
	if score.Score < 90 {
		t.Fatalf("score=%d, want strong complete package signal: %+v", score.Score, score)
	}
	for _, down := range score.Downs {
		if strings.Contains(down, "TCC") {
			t.Fatalf("no-TCC context should not be treated as TCC claim: %+v", score)
		}
	}
}

func TestYieldRouterSemanticCoverageCurrentIntel(t *testing.T) {
	lanes, err := loadAppleYieldLanes(repoRootTestPath("data", "intel", "apple_yield_lanes.json"))
	if err != nil {
		t.Fatal(err)
	}
	rewards, err := loadAppleBountyRewards(repoRootTestPath("data", "intel", "apple_bounty_rewards.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := intelligence.LoadResearchIntel(repoRootTestPath("data", "intel", "apple_research_intel.json"))
	if err != nil {
		t.Fatal(err)
	}
	if issues := yieldRouterSemanticCoverageIssues(lanes, rewards, manifest); len(issues) > 0 {
		t.Fatalf("semantic coverage issues:\n%s", strings.Join(issues, "\n"))
	}
}

func TestYieldRouterSemanticCoverageRejectsBonusAsReward(t *testing.T) {
	lanes, err := loadAppleYieldLanes(repoRootTestPath("data", "intel", "apple_yield_lanes.json"))
	if err != nil {
		t.Fatal(err)
	}
	rewards, err := loadAppleBountyRewards(repoRootTestPath("data", "intel", "apple_bounty_rewards.json"))
	if err != nil {
		t.Fatal(err)
	}
	lanes.Lanes[0].RewardIDs = append(lanes.Lanes[0].RewardIDs, rewards.Bonus[0].ID)
	issues := yieldRouterSemanticCoverageIssues(lanes, rewards, nil)
	want := "references unknown reward_id " + rewards.Bonus[0].ID
	if !strings.Contains(strings.Join(issues, "\n"), want) {
		t.Fatalf("bonus identifier was accepted as base reward: %v", issues)
	}
}

func TestYieldSemanticRoutersAvoidBroadServiceHijack(t *testing.T) {
	lanes, err := loadAppleYieldLanes(repoRootTestPath("data", "intel", "apple_yield_lanes.json"))
	if err != nil {
		t.Fatal(err)
	}
	rows := rankYieldLanes("xpc service audit token confused deputy mach service", lanes.Lanes, 3)
	if len(rows) == 0 {
		t.Fatal("expected a yield lane")
	}
	if rows[0].Skill != "xpc-lifetime-confusion" {
		t.Fatalf("top lane=%s/%s, want xpc-lifetime-confusion", rows[0].LaneID, rows[0].Skill)
	}
	for _, row := range rows {
		if row.LaneID == "pcc-vre-service-lane" {
			t.Fatalf("PCC lane should not match generic XPC service text: %+v", rows)
		}
	}
}

func TestYieldSemanticRoutersCoverLocalImpactLanes(t *testing.T) {
	lanes, err := loadAppleYieldLanes(repoRootTestPath("data", "intel", "apple_yield_lanes.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		text string
		want string
	}{
		{
			name: "tcc sandbox",
			text: "app sandbox tcc photos fda denied baseline",
			want: "sandbox-tcc-sensitive-data-lane",
		},
		{
			name: "packagekit sip",
			text: "packagekit sip-protected privileged write rootless installer sink",
			want: "privileged-sink-sip-lane",
		},
		{
			name: "kernel pac",
			text: "xnu iokit kernel primitive task-port pac controlled call",
			want: "kernel-pac-escalation-lane",
		},
		{
			name: "apple silicon dram alias",
			text: "apple-silicon dram memory-controller dart sep firmware protected-memory address-transform aliasing state",
			want: "kernel-pac-escalation-lane",
		},
		{
			name: "kernel groom",
			text: "heap-grooming mach-port iosurface-pipe kalloc reclaim",
			want: "kernel-groom-matrix-lane",
		},
		{
			name: "pre primitive kernel grammar",
			text: "xnu smbfs smb 3.1.1 negotiate-context parser kernel-grammar-harness runtime-reachable-grammar structure-preserving bounds mutation",
			want: "kernel-grammar-harness-lane",
		},
		{
			name: "explicit hardening bypass",
			text: "hardening bypass lockdown-mode gated-vs-ungated protection bypass",
			want: "hardening-bypass-hunter-lane",
		},
		{
			name: "pcc provisioning",
			text: "pcc private cloud compute vre darwin-init cryptex provisioning archive extraction path traversal splunkloggingd attestation",
			want: "pcc-provisioning-vre-lane",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := rankYieldLanes(tc.text, lanes.Lanes, 3)
			if len(rows) == 0 {
				t.Fatal("expected a yield lane")
			}
			if rows[0].LaneID != tc.want {
				t.Fatalf("top lane=%s/%s, want %s rows=%+v", rows[0].LaneID, rows[0].Skill, tc.want, rows)
			}
		})
	}
}

func TestChainComposePreFlagHighValueLanes(t *testing.T) {
	lanes, err := loadAppleYieldLanes(repoRootTestPath("data", "intel", "apple_yield_lanes.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		node chainNode
		want string
	}{
		{
			name: "wireless pre flag",
			node: chainNode{LeadKey: "rapportd-airdrop", Surface: "AWDL / AirDrop / rapportd", Strategy: "capture replay", Stage: "race-primitive", Artifact: "hold", NextUpgrade: "daemon crash from proximity frame"},
			want: "wireless-proximity-capture-rig",
		},
		{
			name: "srd pre flag",
			node: chainNode{LeadKey: "ios-blastdoor", Surface: "iOS iMessage BlastDoor", Strategy: "device sysdiagnose", Stage: "race-primitive", Artifact: "hold", NextUpgrade: "device-side victim crash"},
			want: "srd-ios-device-lane",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := composeChainNodes([]chainNode{tc.node}, lanes.Lanes, 1)
			if len(rows) != 1 {
				t.Fatalf("rows=%d, want 1", len(rows))
			}
			if rows[0].RecommendedLane != tc.want {
				t.Fatalf("lane=%s, want %s row=%+v", rows[0].RecommendedLane, tc.want, rows[0])
			}
		})
	}
}
