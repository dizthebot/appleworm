package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func yieldRouterSemanticCoverageIssues(lanes *appleYieldLanes, rewards *appleBountyRewards, manifest *intelligence.ResearchIntelManifest) []string {
	var issues []string
	if lanes == nil || rewards == nil {
		return []string{"yield semantic coverage: missing lane or reward model"}
	}

	laneByID := map[string]yieldLane{}
	lanesByReward := map[string][]string{}
	lanesBySkill := map[string][]yieldLane{}
	for _, lane := range lanes.Lanes {
		if strings.TrimSpace(lane.ID) == "" {
			issues = append(issues, "lane with empty id")
			continue
		}
		if _, exists := laneByID[lane.ID]; exists {
			issues = append(issues, fmt.Sprintf("duplicate lane id %s", lane.ID))
		}
		laneByID[lane.ID] = lane
		if strings.TrimSpace(lane.Skill) != "" {
			lanesBySkill[lane.Skill] = append(lanesBySkill[lane.Skill], lane)
		}
		for _, rid := range lane.RewardIDs {
			lanesByReward[rid] = append(lanesByReward[rid], lane.ID)
		}
		if term := brittleHighImpactLaneTerm(lane); term != "" {
			issues = append(issues, fmt.Sprintf("lane %s uses brittle high-impact match term %q", lane.ID, term))
		}
		if lane.TargetFlagRequired && lane.ID != "target-flag-harness-factory" {
			issues = append(issues, fmt.Sprintf("lane %s is target-flag gated outside target-flag harness", lane.ID))
		}
	}

	rewardByID := map[string]appleBountyReward{}
	for _, reward := range rewards.Rewards {
		rewardByID[reward.ID] = reward
	}
	bonusByID := map[string]appleBountyBonus{}
	for _, bonus := range rewards.Bonus {
		bonusByID[bonus.ID] = bonus
	}
	for _, lane := range lanes.Lanes {
		for _, rid := range lane.RewardIDs {
			if _, ok := rewardByID[rid]; !ok {
				issues = append(issues, fmt.Sprintf("lane %s references unknown reward_id %s", lane.ID, rid))
			}
		}
		for _, bid := range lane.BonusIDs {
			if _, ok := bonusByID[bid]; !ok {
				issues = append(issues, fmt.Sprintf("lane %s references unknown bonus_id %s", lane.ID, bid))
			}
		}
	}
	for _, reward := range rewards.Rewards {
		if !yieldRewardRequiresLaneCoverage(reward) {
			continue
		}
		if len(lanesByReward[reward.ID]) == 0 {
			issues = append(issues, fmt.Sprintf("reward %s has no yield lane", reward.ID))
		}
	}

	if manifest != nil {
		for _, cue := range manifest.Cues {
			if !yieldCueRequiresLaneCoverage(cue) {
				continue
			}
			reward, ok := bestBountyRewardForCue(cue, rewards)
			if !ok {
				continue
			}
			row := bountyRankForCue(cue, reward)
			expectedSkill := bountySkillForCue(row, cue)
			if !yieldSkillRequiresLaneCoverage(expectedSkill) {
				continue
			}
			if len(lanesBySkill[expectedSkill]) == 0 {
				issues = append(issues, fmt.Sprintf("cue %s expects skill %s but no lane has that skill", cue.ID, expectedSkill))
				continue
			}
			rows := rankYieldLanes(bountyCueText(cue), lanes.Lanes, 12)
			if len(rows) == 0 {
				issues = append(issues, fmt.Sprintf("cue %s expects skill %s but matches no yield lane", cue.ID, expectedSkill))
				continue
			}
			if !yieldRowsContainSkill(rows, expectedSkill) {
				issues = append(issues, fmt.Sprintf("cue %s expects skill %s but candidate lanes omit it; top lane is %s/%s", cue.ID, expectedSkill, rows[0].LaneID, rows[0].Skill))
			}
		}
	}

	sort.Strings(issues)
	return issues
}

func yieldRowsContainSkill(rows []yieldPlanRow, skill string) bool {
	for _, row := range rows {
		if row.Skill == skill {
			return true
		}
	}
	return false
}

func yieldRewardRequiresLaneCoverage(reward appleBountyReward) bool {
	if reward.MaxRewardUSD >= 100000 {
		return true
	}
	if reward.TargetFlagRequired {
		return true
	}
	switch reward.ID {
	case "macos-tcc-sensitive-data-no-flag", "macos-sandbox-only", "macos-gatekeeper-limited":
		return true
	default:
		return false
	}
}

func yieldCueRequiresLaneCoverage(cue intelligence.ResearchIntelCue) bool {
	status := strings.ToLower(strings.TrimSpace(cue.Status))
	if status == "retired" || status == "dead" || status == "submitted" {
		return false
	}
	for _, sourceID := range cue.SourceIDs {
		if strings.TrimSpace(sourceID) == intelligence.DefaultAppleCVEResearchSourceID {
			return false
		}
	}
	if cue.Priority < 70 {
		return false
	}
	text := strings.ToLower(strings.Join([]string{
		cue.ID,
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.HarnessIdea,
		strings.Join(cue.Tags, " "),
	}, " "))
	if containsAny(text,
		"submission-history", "proof-template", "methodology", "course-to-appleworm",
		"hidden-zero", "securitycontext-public-repo", "google-security-research",
		"harness-capability", "ios-on-macos", "native fuzzing bridge", "discovery accelerator",
		"lead-sieve") {
		return false
	}
	return true
}

func yieldSkillRequiresLaneCoverage(skill string) bool {
	switch strings.TrimSpace(skill) {
	case "srd-ios-device-lane",
		"target-flag-harness-factory",
		"gatekeeper-complete-bypass",
		"wireless-proximity-chain",
		"browser-sandbox-chain",
		"sandbox-tcc-bypass",
		"pcc-service-safety",
		"privileged-sink-gap",
		"xpc-lifetime-confusion",
		"pac-dataonly-escalation",
		"kernel-groom-matrix":
		return true
	default:
		return false
	}
}

func brittleHighImpactLaneTerm(lane yieldLane) string {
	if lane.RewardCeilingUSD < 100000 {
		return ""
	}
	switch lane.ID {
	case "target-flag-harness-factory", "privileged-consumer-conversion-lane":
		return ""
	}
	for _, term := range lane.MatchAny {
		switch strings.ToLower(strings.TrimSpace(term)) {
		case "service", "server", "device", "protected", "container", "data", "file", "user":
			return term
		}
	}
	return ""
}

func summarizeIssues(issues []string, limit int) string {
	if len(issues) == 0 {
		return "0 issue(s)"
	}
	if limit <= 0 || len(issues) <= limit {
		return fmt.Sprintf("%d issue(s): %s", len(issues), strings.Join(issues, "; "))
	}
	return fmt.Sprintf("%d issue(s): %s; ...", len(issues), strings.Join(issues[:limit], "; "))
}
