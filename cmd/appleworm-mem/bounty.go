package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

const defaultAppleBountyRewardsPath = "data/intel/apple_bounty_rewards.json"

type appleBountyRewards struct {
	Version   int                 `json:"version"`
	UpdatedAt string              `json:"updated_at"`
	SourceURL string              `json:"source_url"`
	Notes     string              `json:"notes"`
	Bonus     []appleBountyBonus  `json:"bonus"`
	Rewards   []appleBountyReward `json:"rewards"`
}

type appleBountyBonus struct {
	ID          string  `json:"id"`
	Description string  `json:"description"`
	Multiplier  float64 `json:"multiplier"`
}

type appleBountyReward struct {
	ID                 string   `json:"id"`
	Scope              string   `json:"scope"`
	EntryPoint         string   `json:"entry_point"`
	EndPoint           string   `json:"end_point"`
	MaxRewardUSD       int      `json:"max_reward_usd"`
	TargetFlagRequired bool     `json:"target_flag_required"`
	Artifact           string   `json:"artifact"`
	MatchAny           []string `json:"match_any"`
	MatchAll           []string `json:"match_all"`
	Upgrade            string   `json:"upgrade"`
}

type bountyRankRow struct {
	LeadKey             string  `json:"lead_key"`
	CueID               string  `json:"cue_id"`
	Title               string  `json:"title"`
	Component           string  `json:"component"`
	BugClass            string  `json:"bug_class"`
	Status              string  `json:"status"`
	RewardID            string  `json:"reward_id"`
	Scope               string  `json:"scope"`
	EntryPoint          string  `json:"entry_point"`
	EndPoint            string  `json:"end_point"`
	MaxRewardUSD        int     `json:"max_reward_usd"`
	TargetFlagRequired  bool    `json:"target_flag_required"`
	ExpectedValue       float64 `json:"expected_value"`
	Reachability        float64 `json:"reachability"`
	ArtifactConfidence  float64 `json:"artifact_confidence"`
	Novelty             float64 `json:"novelty"`
	Effort              float64 `json:"effort"`
	BountyTier          string  `json:"bounty_tier"`
	NextUpgrade         string  `json:"next_upgrade"`
	RequiredArtifact    string  `json:"required_artifact"`
	LeaseCommand        string  `json:"lease_command"`
	BonusProbe          string  `json:"bonus_probe"`
	MacOnlyDownrankNote string  `json:"mac_only_downrank_note,omitempty"`
}

func cmdBountyRank(args []string) {
	sub := "leads"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	rewards, err := loadAppleBountyRewards(appleBountyRewardsPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "bounty-rank:", err)
		os.Exit(1)
	}
	switch sub {
	case "rewards":
		fs := flag.NewFlagSet("bounty-rank rewards", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		if *jsonOut {
			emitJSON(rewards)
			return
		}
		printAppleBountyRewards(rewards)
	case "leads":
		fs := flag.NewFlagSet("bounty-rank leads", flag.ExitOnError)
		status := fs.String("status", "open", "research-intel status filter")
		class := fs.String("class", "", "focus class alias")
		tag := fs.String("tag", "", "research-intel tag filter")
		component := fs.String("component", "", "component/boundary substring filter")
		minReward := fs.Int("min-reward", 0, "minimum reward ceiling in USD")
		limit := fs.Int("n", 12, "maximum rows")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		if strings.TrimSpace(*tag) == "" {
			*tag = researchIntelTagForClass(*class)
		}
		manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath())
		if err != nil {
			fmt.Fprintln(os.Stderr, "bounty-rank:", err)
			os.Exit(1)
		}
		state, err := intelligence.LoadResearchIntelState(researchIntelStatePath())
		if err != nil {
			fmt.Fprintln(os.Stderr, "bounty-rank:", err)
			os.Exit(1)
		}
		cues := manifest.Query(intelligence.ResearchIntelQuery{
			Status:    *status,
			Tag:       *tag,
			Component: *component,
			Limit:     0,
		}, state)
		rows := rankBountyLeads(cues, rewards, state, *minReward, *limit)
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printBountyRankRows(rows)
	default:
		fmt.Fprintln(os.Stderr, "bounty-rank: expected leads|rewards")
		os.Exit(2)
	}
}

func appleBountyRewardsPath() string {
	if p := strings.TrimSpace(os.Getenv("APPLEWORM_BOUNTY_REWARDS")); p != "" {
		return p
	}
	return defaultAppleBountyRewardsPath
}

func loadAppleBountyRewards(path string) (*appleBountyRewards, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rewards appleBountyRewards
	if err := json.Unmarshal(raw, &rewards); err != nil {
		return nil, fmt.Errorf("parse bounty rewards %s: %w", path, err)
	}
	if len(rewards.Rewards) == 0 {
		return nil, fmt.Errorf("bounty rewards %s has no rewards", path)
	}
	return &rewards, nil
}

func rankBountyLeads(cues []intelligence.ResearchIntelCue, rewards *appleBountyRewards, state *intelligence.ResearchIntelState, minReward, limit int) []bountyRankRow {
	rows := make([]bountyRankRow, 0, len(cues))
	now := time.Now().Unix()
	// A research-intel lead parked on a typed pre-target RESOURCE blocker (an
	// absent VM/device/companion/GUI session/signing identity or a denying host
	// policy) must not be re-ranked to the hunter every cycle: the blocker is a
	// fleet fact, not a lead fact, so nothing this ranker emits can clear it. Only
	// a newer resource_delta for the same resource class (lead-scoped, or
	// fleet-scoped for a singleton lab resource) unparks it. Without this the
	// ranker re-served the same host-policy-blocked lead every cycle -- the top
	// recurring feedback error (agx-saved-state ... transient-infra:host-policy,
	// retry-later) -- exactly the re-pick loop yield-next already suppresses via
	// leadAwaitingResourceDelta.
	resourceFeedback := learning.FeedbackRecords(0)
	type historyFactors struct{ learned, verdict float64 }
	factorsByClass := map[string]historyFactors{}
	for _, cue := range cues {
		if !researchIntelCueIsBountyTarget(cue) {
			continue
		}
		// Typed state overlay: a cue marked dead/covered/submitted/deferred by
		// `research-intel mark` is closed even when the manifest row is still
		// `new` (2026-11-26: cue feed-github-search-sptm-kernelcache-d3186b85c957
		// was marked dead 09:13Z and re-leased as top yield minutes later).
		if !researchIntelCueBountyOpen(cue, state) {
			continue
		}
		if canonicalLeadWorkspaceClosed("research-intel-" + cue.ID) {
			continue
		}
		if leadAwaitingResourceDelta("research-intel-"+cue.ID, resourceFeedback) {
			continue
		}
		reward, ok := bestBountyRewardForCue(cue, rewards)
		if !ok || reward.MaxRewardUSD < minReward {
			continue
		}
		class := bountyClassForCue(cue)
		factors, ok := factorsByClass[class]
		if !ok {
			factors = historyFactors{
				learned: learnedClassFactorForBounty(class, now),
				verdict: verdictRealizedFactorForBounty(class),
			}
			factorsByClass[class] = factors
		}
		row := bountyRankForCueWithHistory(cue, reward, factors.learned, factors.verdict)
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if math.Abs(rows[i].ExpectedValue-rows[j].ExpectedValue) > 0.0001 {
			return rows[i].ExpectedValue > rows[j].ExpectedValue
		}
		if rows[i].MaxRewardUSD != rows[j].MaxRewardUSD {
			return rows[i].MaxRewardUSD > rows[j].MaxRewardUSD
		}
		return rows[i].CueID < rows[j].CueID
	})
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

func researchIntelCueBountyOpen(cue intelligence.ResearchIntelCue, state *intelligence.ResearchIntelState) bool {
	// EffectiveStatus(state) applies the typed research-intel mark overlay
	// (apple_research_state.json) on top of the manifest row, so a cue
	// `research-intel mark`ed dead/covered/submitted/deferred stops ranking even
	// though its manifest status still reads `new`.
	switch strings.ToLower(strings.TrimSpace(cue.EffectiveStatus(state))) {
	case "covered", "dead", "submitted", "deferred":
		return false
	default:
		return true
	}
}

func canonicalLeadWorkspaceClosed(leadKey string) bool {
	info, err := learning.LeadWorkspaceForKey(leadKey)
	if err != nil {
		return false
	}
	dossier, ok := learning.LeadDossierFor(info)
	if !ok {
		return false
	}
	// Typed PRE_TARGET resource parks are not terminal closures: a dossier whose
	// escalation park has already been cleared by a recorded resource_delta must
	// re-enter ranking instead of staying permanently suppressed.
	return learning.LeadDossierClosureSuppresses(leadKey, dossier)
}

func researchIntelCueIsBountyTarget(cue intelligence.ResearchIntelCue) bool {
	if researchIntelCueOwnedByAppleCVELifecycle(cue) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(cue.BugClass)) {
	case "evidence-pattern-transfer",
		"fuzzing-process-hardening",
		"harness-capability",
		"lead-selection-workflow",
		"lead-triage-scoring",
		"reverse-engineering-proof-workflow",
		"submission-quality-control":
		return false
	}
	for _, tag := range cue.Tags {
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "lead-selection", "submission-history", "evidence-patterns", "course-transfer":
			return false
		}
	}
	// Unvetted external feed cue (third-party repo/write-up) with no known bug
	// class must not enter the $-ranked hunt queue: bestBountyRewardForCue would
	// map its prose to the top reward row and waste a lease on a lead with no
	// vulnerability evidence (2026-11-26: secretsifter-desktop cue, no Apple
	// component, ranked p96 EV 19686 top-of-queue). Such cues belong in the cheap
	// vetting lane; a later `research-intel mark`/typed bug_class still re-admits
	// one that proves to be an Apple bug write-up.
	if researchIntelCueHasTag(cue, "unvetted-external") {
		// A class derived from feed title keywords was never vetted (2026-12-03:
		// "Zero-Click" in a repo name became "remote code execution"); only a typed
		// mark (bug_class_source != title-inferred) re-admits.
		if strings.EqualFold(strings.TrimSpace(cue.BugClassSource), "title-inferred") {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(cue.BugClass)) {
		case "", "unknown", "unknown-service", "unknown-services":
			return false
		}
	}
	return true
}

func researchIntelCueOwnedByAppleCVELifecycle(cue intelligence.ResearchIntelCue) bool {
	for _, sourceID := range cue.SourceIDs {
		if strings.EqualFold(strings.TrimSpace(sourceID), "apple-cve-matrix") {
			return true
		}
	}
	if !researchIntelCueHasTag(cue, "apple-cve") {
		return false
	}
	for _, tag := range []string{
		"variant-hunt",
		"miss-review",
		"historical-victim",
		"target-map",
		"taxonomy-repair",
	} {
		if researchIntelCueHasTag(cue, tag) {
			return true
		}
	}
	return false
}

func bestBountyRewardForCue(cue intelligence.ResearchIntelCue, rewards *appleBountyRewards) (appleBountyReward, bool) {
	text := bountyCueText(cue)
	var best appleBountyReward
	bestScore := 0
	for _, reward := range rewards.Rewards {
		score := bountyRewardMatchScore(text, reward)
		if score == 0 {
			continue
		}
		if score > bestScore || (score == bestScore && reward.MaxRewardUSD > best.MaxRewardUSD) {
			best = reward
			bestScore = score
		}
	}
	return best, bestScore > 0
}

func bountyRewardMatchScore(text string, reward appleBountyReward) int {
	score := 0
	if len(reward.MatchAny) > 0 {
		any := false
		for _, term := range reward.MatchAny {
			if bountyTermMatch(text, term) {
				any = true
				score++
			}
		}
		if !any {
			return 0
		}
	}
	for _, term := range reward.MatchAll {
		if !bountyTermMatch(text, term) {
			return 0
		}
		score += 3
	}
	if reward.TargetFlagRequired && strings.Contains(text, "target-flag") {
		score += 2
	}
	score += reward.MaxRewardUSD / 100000
	return score
}

func bountyTermMatch(text, term string) bool {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return true
	}
	switch term {
	case "sensitive":
		return strings.Contains(text, "sensitive") || strings.Contains(text, "protected") || strings.Contains(text, "photos") || strings.Contains(text, "contacts") || strings.Contains(text, "location") || strings.Contains(text, "camera") || strings.Contains(text, "microphone") || strings.Contains(text, "credentials") || strings.Contains(text, "keychain") || strings.Contains(text, "fda")
	case "code execution":
		return strings.Contains(text, "code execution") || strings.Contains(text, "code-exec") || containsAtWordStart(text, "rce") || strings.Contains(text, "controlled call") || strings.Contains(text, "pc control")
	case "kernel":
		return strings.Contains(text, "kernel") || strings.Contains(text, "xnu") || strings.Contains(text, "iokit") || strings.Contains(text, "driverkit") || strings.Contains(text, "task-port")
	case "sandbox":
		return strings.Contains(text, "sandbox")
	case "userspace":
		return (strings.Contains(text, "user space") || strings.Contains(text, "userspace") || strings.Contains(text, "victim process") || strings.Contains(text, "webcontent")) && !bountyTermMatch(text, "kernel")
	case "0-click", "zero-click":
		return strings.Contains(text, "0-click") || strings.Contains(text, "zero-click") || strings.Contains(text, "no user interaction")
	case "request data":
		return strings.Contains(text, "request data") || strings.Contains(text, "user's request") || strings.Contains(text, "users request")
	default:
		if !strings.Contains(term, " ") {
			return researchIntelHasTerm(text, term)
		}
		return strings.Contains(text, term)
	}
}

func bountyCueText(cue intelligence.ResearchIntelCue) string {
	return strings.ToLower(strings.Join([]string{
		cue.ID,
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.AttackerModel,
		cue.Preconditions,
		cue.HarnessIdea,
		cue.ArtifactRequirement,
		cue.RejectionRisk,
		strings.Join(cue.Tags, " "),
	}, " "))
}

func bountyRankForCue(cue intelligence.ResearchIntelCue, reward appleBountyReward) bountyRankRow {
	class := bountyClassForCue(cue)
	return bountyRankForCueWithHistory(
		cue,
		reward,
		learnedClassFactorForBounty(class, time.Now().Unix()),
		verdictRealizedFactorForBounty(class),
	)
}

var learnedClassFactorForBounty = learning.LearnedClassFactor
var verdictRealizedFactorForBounty = learning.VerdictRealizedFactor

func bountyClassForCue(cue intelligence.ResearchIntelCue) string {
	return learning.ClassifySurface(strings.Join([]string{cue.BugClass, cue.Component, cue.Boundary, cue.Title, strings.Join(cue.Tags, " ")}, " "))
}

func bountyRankForCueWithHistory(cue intelligence.ResearchIntelCue, reward appleBountyReward, learnedFactor, verdictFactor float64) bountyRankRow {
	reachability := bountyReachability(cue)
	confidence := bountyArtifactConfidence(cue)
	novelty := bountyNovelty(cue)
	effort := bountyEffort(cue, reward)
	// Join the payout ceiling with what the loop has actually LEARNED and what Apple actually SAID:
	//   - learnedFactor folds the bandit's decayed per-class mean into ranking (previously the learned
	//     reward was shown to the model but never mechanically ranked leads).
	//   - verdictFactor folds realized Apple verdicts in (a rejected/struck class ranks below a paying
	//     one at the same ceiling). Both are 1.0 when there is no history, so cold leads are unchanged.
	expected := float64(reward.MaxRewardUSD) * reachability * confidence * novelty / effort * learnedFactor * verdictFactor
	upgrade := strings.TrimSpace(reward.Upgrade)
	if upgrade == "" {
		upgrade = researchIntelBountyYield(cue).Upgrade
	}
	note := ""
	if reward.Scope == "macOS" && reward.MaxRewardUSD <= 10000 {
		note = "macOS-only low ceiling: upgrade to Gatekeeper $100K, sensitive-data sandbox escape, kernel, browser, or remote/proximity chain."
	}
	return bountyRankRow{
		LeadKey:             cue.LeadKey(),
		CueID:               cue.ID,
		Title:               cue.Title,
		Component:           cue.Component,
		BugClass:            cue.BugClass,
		Status:              cue.Status,
		RewardID:            reward.ID,
		Scope:               reward.Scope,
		EntryPoint:          reward.EntryPoint,
		EndPoint:            reward.EndPoint,
		MaxRewardUSD:        reward.MaxRewardUSD,
		TargetFlagRequired:  reward.TargetFlagRequired,
		ExpectedValue:       math.Round(expected),
		Reachability:        reachability,
		ArtifactConfidence:  confidence,
		Novelty:             novelty,
		Effort:              effort,
		BountyTier:          researchIntelBountyYield(cue).Tier,
		NextUpgrade:         upgrade,
		RequiredArtifact:    reward.Artifact,
		LeaseCommand:        fmt.Sprintf("./bin/appleworm-mem lease -key %s -surface %q -strategy bounty-ranked -class %q -method %s -location %q", cue.LeadKey(), cue.Component, cue.BugClass, researchIntelMethod(cue), cue.Component),
		BonusProbe:          "check beta-only regression (+50%) and Lockdown Mode bypass (+100%) before final tier call",
		MacOnlyDownrankNote: note,
	}
}

// bountyReachabilityByClass keys reachability off the cue's TYPED win-class (bountyClassForCue, the same
// canonical vocabulary VerdictRealizedFactor/LearnedClassFactor use — derived from the structured
// Boundary/Component/BugClass/Title/Tags fields), not a one-off substring ladder re-scanning the full
// joined cue text. Two cues in the same class reach the same score regardless of how their free-text
// fields happen to be worded (structured-signals HARD RULE).
var bountyReachabilityByClass = map[string]float64{
	// 0-click/kernel/PCC surfaces need the most setup (victim delivery, hardware, or a VRE) before a
	// runtime conversion attempt is even possible.
	"wireless-proximity-0click":      0.45,
	"0-click-proximity-parser":       0.45,
	"kernel-memory-corruption":       0.45,
	"kernel-primitive-conversion":    0.45,
	"kernel-groom-matrix":            0.45,
	"kernel-grammar-harness":         0.45,
	"kernel-reachability-workflow":   0.45,
	"mach-port-primitive-conversion": 0.45,
	"pcc-boundary-impact":            0.45,
	// Stock-app / browser-sandbox surfaces run on a real device/VM with an everyday consumer already
	// present (Spotlight, QuickLook, WebKit, AirDrop, …), so the producer side is the cheapest to reach.
	"browser-sandbox-escape":           0.75,
	"sandbox-escape":                   0.75,
	"tcc/sandbox-data":                 0.75,
	"0-click-victim-artifact-template": 0.75,
}

func bountyReachability(cue intelligence.ResearchIntelCue) float64 {
	if r, ok := bountyReachabilityByClass[bountyClassForCue(cue)]; ok {
		return r
	}
	return 0.55
}

// bountyArtifactConfidence is grounded in the cue's own ASSESSED bounty tier (researchIntelBountyYield,
// which prefers the cue's structured YieldTier field), converted through verdict.go's realized tierWeight
// scale (D=1.0 .. S=6.0, unknown=1.5). This replaced a free-text keyword ladder that ranked an
// ArtifactRequirement merely MENTIONING "target flag" as the single highest-confidence artifact type
// (0.85): the realized Apple verdict ledger holds 0 accepted / 2 rejected Target Flag submissions (both
// fabricated loopback captures), so a textual mention of "target flag" was never evidence of a strong
// artifact — the same inversion fixed in outcome.go's RewardTargetFlag and hunt-actionability.mjs's
// HUNT_URGENCY_SCORES. It must stay a PURE function of the cue, never the live verdict ledger:
// TestRankBountyLeadsPaidVerdictRaisesClassEV asserts a paid verdict scales lead EV by EXACTLY
// VerdictRealizedFactor, which only holds if confidence does not also move when the ledger does.
func bountyArtifactConfidence(cue intelligence.ResearchIntelCue) float64 {
	w := learning.TierWeight(researchIntelBountyYield(cue).Tier)
	// Linear D(1.0)->0.40 .. S(6.0)->0.85; unknown(1.5) sits just above the D floor.
	conf := 0.40 + (w-1.0)/5.0*0.45
	switch {
	case conf > 0.85:
		return 0.85
	case conf < 0.40:
		return 0.40
	default:
		return conf
	}
}

func bountyNovelty(cue intelligence.ResearchIntelCue) float64 {
	text := bountyCueText(cue)
	switch {
	case strings.Contains(text, "submitted") || strings.Contains(text, "duplicate") || strings.Contains(text, "rejection"):
		return 0.25
	case strings.Contains(text, "local-"):
		return 0.55
	default:
		return 1.0
	}
}

func bountyEffort(cue intelligence.ResearchIntelCue, reward appleBountyReward) float64 {
	text := bountyCueText(cue)
	switch {
	case reward.MaxRewardUSD >= 1000000:
		return 5.0
	case strings.Contains(text, "kernel") || containsWholeWord(text, "pac") || strings.Contains(text, "wireless") || strings.Contains(text, "0-click"):
		return 4.0
	case strings.Contains(text, "gatekeeper") || strings.Contains(text, "tcc") || strings.Contains(text, "sandbox"):
		return 2.0
	default:
		return 3.0
	}
}

func printAppleBountyRewards(rewards *appleBountyRewards) {
	fmt.Printf("Apple bounty reward model: %d rewards, source=%s updated=%s\n", len(rewards.Rewards), rewards.SourceURL, rewards.UpdatedAt)
	for _, reward := range rewards.Rewards {
		flag := ""
		if reward.TargetFlagRequired {
			flag = " target_flag"
		}
		fmt.Printf("%-42s $%-8d %s -> %s%s\n", reward.ID, reward.MaxRewardUSD, reward.EntryPoint, reward.EndPoint, flag)
	}
}

func printBountyRankRows(rows []bountyRankRow) {
	if len(rows) == 0 {
		fmt.Println("(no bounty-ranked leads match)")
		return
	}
	fmt.Println("Bounty-ranked Apple leads. Reward ceiling is not eligibility; Gate-0 artifact and Target Flags still decide.")
	for _, row := range rows {
		fmt.Printf("lead=%s cue=%s reward=%s max=$%d ev=%.0f tier=%s target_flag=%t\n", row.LeadKey, row.CueID, row.RewardID, row.MaxRewardUSD, row.ExpectedValue, row.BountyTier, row.TargetFlagRequired)
		fmt.Printf("  outcome: %s -> %s\n", row.EntryPoint, row.EndPoint)
		fmt.Printf("  artifact: %s\n", row.RequiredArtifact)
		fmt.Printf("  upgrade: %s\n", row.NextUpgrade)
		if row.MacOnlyDownrankNote != "" {
			fmt.Printf("  downrank: %s\n", row.MacOnlyDownrankNote)
		}
		fmt.Printf("  lease: %s\n", row.LeaseCommand)
		fmt.Printf("  bonus: %s\n", row.BonusProbe)
	}
}
