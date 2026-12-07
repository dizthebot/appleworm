package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

type confirmedFinding struct {
	ID                        string   `json:"id"`
	CVEID                     string   `json:"cve_id"`
	Component                 string   `json:"component"`
	Impact                    string   `json:"impact"`
	Description               string   `json:"description"`
	ExpectedCategory          string   `json:"expected_category"`
	ExpectedVulnClass         string   `json:"expected_vuln_class"`
	ExpectedPriority          float64  `json:"expected_priority"`
	ExpectedTargetImages      []string `json:"expected_target_images"`
	ExpectedSkill             string   `json:"expected_skill"`
	ExpectedRewardCeilingUSD  int      `json:"expected_reward_ceiling_usd"`
	ExpectedTier              string   `json:"expected_tier"`
	ExpectedTargetFlagFamily  string   `json:"expected_target_flag_family"`
	ExpectedTargetFlagApplies bool     `json:"expected_target_flag_applies"`
}

func loadConfirmedFindings(t *testing.T) []confirmedFinding {
	t.Helper()
	b, err := os.ReadFile("../../internal/intelligence/testdata/confirmed_findings.json")
	if err != nil {
		t.Fatalf("read confirmed findings fixture: %v", err)
	}
	var findings []confirmedFinding
	if err := json.Unmarshal(b, &findings); err != nil {
		t.Fatalf("parse confirmed findings fixture: %v", err)
	}
	return findings
}

func confirmedFindingBoundary(category string) string {
	switch category {
	case "sandbox_escape":
		return "app sandbox escape"
	case "privilege_escalation":
		return "local privilege escalation"
	case "remote_code_execution":
		return "browser remote code execution"
	case "information_disclosure":
		return "kernel information disclosure"
	case "privacy_bypass":
		return "app sandbox privacy bypass"
	default:
		return "Apple security boundary"
	}
}

func TestConfirmedFindingsSkillAndReward(t *testing.T) {
	for _, f := range loadConfirmedFindings(t) {
		t.Run(f.ID, func(t *testing.T) {
			row := intelligence.AppleCVEMatrixRow{
				Component:    f.Component,
				Category:     f.ExpectedCategory,
				VulnClass:    f.ExpectedVulnClass,
				Impact:       f.Impact,
				Description:  f.Description,
				TargetImages: f.ExpectedTargetImages,
			}
			if got := appleCVESkill(row); got != f.ExpectedSkill {
				t.Fatalf("skill=%q, want %q", got, f.ExpectedSkill)
			}
			if got := appleCVERewardCeiling(row); got != f.ExpectedRewardCeilingUSD {
				t.Fatalf("reward_ceiling_usd=%d, want %d", got, f.ExpectedRewardCeilingUSD)
			}
		})
	}
}

func TestConfirmedFindingsTierRouting(t *testing.T) {
	for _, f := range loadConfirmedFindings(t) {
		t.Run(f.ID, func(t *testing.T) {
			cue := intelligence.ResearchIntelCue{
				Title:               f.Component + " " + f.ExpectedVulnClass,
				Component:           f.Component,
				Boundary:            confirmedFindingBoundary(f.ExpectedCategory),
				BugClass:            strings.ReplaceAll(f.ExpectedVulnClass, " ", "-"),
				Primitive:           f.Impact,
				ArtifactRequirement: "Gate-0 artifact",
			}
			got := researchIntelBountyYield(cue)
			if got.Tier != f.ExpectedTier {
				t.Fatalf("tier=%q, want %q", got.Tier, f.ExpectedTier)
			}
		})
	}
}

func TestConfirmedFindingsTargetFlagApplicability(t *testing.T) {
	for _, f := range loadConfirmedFindings(t) {
		t.Run(f.ID, func(t *testing.T) {
			text := strings.ToLower(strings.Join([]string{
				f.Component,
				f.Impact,
				f.Description,
				f.ExpectedCategory,
				f.ExpectedVulnClass,
				f.ExpectedSkill,
			}, " "))
			plan := targetFlagPlanForText(text)
			if plan.Family != f.ExpectedTargetFlagFamily {
				t.Fatalf("target_flag_family=%q, want %q", plan.Family, f.ExpectedTargetFlagFamily)
			}
			if plan.Applies != f.ExpectedTargetFlagApplies {
				t.Fatalf("target_flag_applies=%v, want %v", plan.Applies, f.ExpectedTargetFlagApplies)
			}
			if f.ExpectedTargetFlagApplies && plan.NextCommand == "" {
				t.Fatalf("expected next command for applicable target flag, got none")
			}
		})
	}
}

