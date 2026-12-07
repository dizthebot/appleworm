package intelligence

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/hazcod/appleworm/internal/variantdiff"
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
	b, err := os.ReadFile("testdata/confirmed_findings.json")
	if err != nil {
		t.Fatalf("read confirmed findings fixture: %v", err)
	}
	var findings []confirmedFinding
	if err := json.Unmarshal(b, &findings); err != nil {
		t.Fatalf("parse confirmed findings fixture: %v", err)
	}
	return findings
}

// expandFixtureTargetImages resolves the "@webkit-family" sentinel to the single
// canonical WebKit-family set. The fixture used to COPY that list literally, so
// when the family gained WebCore (CVE-2026-64728) and later libANGLE-shared
// (CVE-2026-43709), the copy kept asserting the stale three-image scope and this
// test actively defended the target-map gap. A sentinel cannot drift.
func expandFixtureTargetImages(expected []string) []string {
	var out []string
	for _, image := range expected {
		if image == "@webkit-family" {
			out = append(out, variantdiff.WebKitFamilyImages()...)
			continue
		}
		out = append(out, image)
	}
	return out
}

func TestConfirmedFindingsClassifier(t *testing.T) {
	for _, f := range loadConfirmedFindings(t) {
		t.Run(f.ID, func(t *testing.T) {
			targets := TargetImagesForAppleComponent(f.Component, f.Impact+" "+f.Description)
			if !reflect.DeepEqual(targets, expandFixtureTargetImages(f.ExpectedTargetImages)) {
				t.Fatalf("target_images=%+v, want %+v", targets, f.ExpectedTargetImages)
			}
			if len(targets) == 0 {
				t.Fatalf("confirmed finding %s mapped to zero targets", f.ID)
			}
			if status := appleCVEInitialStatus(targets); status != "needs-diff" {
				t.Fatalf("initial status=%q, want needs-diff", status)
			}

			category, vulnClass := classifyAppleCVE(f.Component, f.Impact, f.Description)
			if category != f.ExpectedCategory {
				t.Fatalf("category=%q, want %q", category, f.ExpectedCategory)
			}
			if vulnClass != f.ExpectedVulnClass {
				t.Fatalf("vuln_class=%q, want %q", vulnClass, f.ExpectedVulnClass)
			}

			priority := appleCVEPriority(category, vulnClass, f.Component, f.Impact)
			if priority != f.ExpectedPriority {
				t.Fatalf("priority=%.0f, want %.0f", priority, f.ExpectedPriority)
			}
		})
	}
}
