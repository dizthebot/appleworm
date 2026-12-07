package token

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/hazcod/appleworm/internal/slackfmt"
)

// SlackMessage represents a Slack webhook message
type SlackMessage struct {
	Text        string       `json:"text"`
	Username    string       `json:"username,omitempty"`
	IconEmoji   string       `json:"icon_emoji,omitempty"`
	Channel     string       `json:"channel,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
}

// Attachment represents a Slack message attachment
type Attachment struct {
	Color     string   `json:"color,omitempty"`
	Title     string   `json:"title,omitempty"`
	Text      string   `json:"text,omitempty"`
	Fields    []Field  `json:"fields,omitempty"`
	MrkdwnIn  []string `json:"mrkdwn_in,omitempty"`
	Timestamp int64    `json:"ts,omitempty"`
}

// Field represents a field in a Slack attachment
type Field struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

// SendSlackAlert sends a token usage alert to Slack
func SendSlackAlert(webhookURL, message string) error {
	if webhookURL == "" {
		return fmt.Errorf("slack webhook URL not configured")
	}

	slackMsg := SlackMessage{
		Text:      slackfmt.Normalize(message),
		Username:  "APPLEWORM Token Monitor",
		IconEmoji: ":moneybag:",
	}

	jsonData, err := json.Marshal(slackMsg)
	if err != nil {
		return fmt.Errorf("failed to marshal slack message: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to send slack message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack webhook returned status %d", resp.StatusCode)
	}

	return nil
}

// SendOptimizationReport sends a comprehensive optimization report to Slack
func SendOptimizationReport(webhookURL string, report *OptimizationReport) error {
	if webhookURL == "" {
		return fmt.Errorf("slack webhook URL not configured")
	}

	// Build the main message
	text := fmt.Sprintf("📊 **APPLEWORM Token Optimization Report** - %s", report.Period)

	// Build attachments for detailed data
	var attachments []Attachment

	// Monthly projection attachment
	projectionColor := "good"
	if report.MonthlyProjection.IsOverBudget {
		projectionColor = "danger"
	}

	projectionText := fmt.Sprintf(`**Projected Monthly Cost**: €%.2f
**Projected Tokens**: %d
**Days Remaining**: %d
%s`,
		report.MonthlyProjection.ProjectedCostEUR,
		report.MonthlyProjection.ProjectedTokens,
		report.MonthlyProjection.DaysRemaining,
		func() string {
			if report.MonthlyProjection.IsOverBudget {
				return fmt.Sprintf("⚠️ **Over budget!** Recommended: €%.2f", report.MonthlyProjection.RecommendedBudget)
			}
			return "✅ Within budget"
		}())

	attachments = append(attachments, Attachment{
		Color:     projectionColor,
		Title:     "Monthly Projection",
		Text:      projectionText,
		Timestamp: time.Now().Unix(),
	})

	// RTK utilization attachment
	rtkColor := "good"
	if report.RTKUtilization.SavingsRate < 0.3 {
		rtkColor = "warning"
	}

	rtkText := fmt.Sprintf(`**Savings Rate**: %.1f%%
**Total Savings**: %d tokens
**Cost Saved**: €%.2f
**Status**: %s`,
		report.RTKUtilization.SavingsRate*100,
		report.RTKUtilization.TotalSavings,
		report.RTKUtilization.SavingsCostEUR,
		func() string {
			if report.RTKUtilization.Enabled {
				if report.RTKUtilization.SavingsRate > 0.6 {
					return "Excellent utilization"
				} else if report.RTKUtilization.SavingsRate > 0.3 {
					return "Good utilization"
				} else {
					return "Underutilized - room for improvement"
				}
			}
			return "Not enabled - major savings opportunity"
		}())

	attachments = append(attachments, Attachment{
		Color: rtkColor,
		Title: "RTK Utilization",
		Text:  rtkText,
	})

	// Effort level optimization attachment
	effortColor := "warning"
	if report.EffortOptimization.OptimalDistribution {
		effortColor = "good"
	}

	effortText := fmt.Sprintf(`**Max Effort**: %d tokens
**Medium Effort**: %d tokens
**Low Effort**: %d tokens
**Distribution**: %s`,
		report.EffortOptimization.MaxEffortUsage,
		report.EffortOptimization.MediumEffortUsage,
		report.EffortOptimization.LowEffortUsage,
		func() string {
			if report.EffortOptimization.OptimalDistribution {
				return "Optimal"
			}
			return "Needs adjustment"
		}())

	attachments = append(attachments, Attachment{
		Color: effortColor,
		Title: "Claude Effort Level Analysis",
		Text:  effortText,
	})

	// High-usage workflows attachment
	if len(report.HighUsageWorkflows) > 0 {
		workflowFields := []Field{}
		for _, workflow := range report.HighUsageWorkflows {
			workflowFields = append(workflowFields, Field{
				Title: workflow.Name,
				Value: fmt.Sprintf("%d tokens (€%.2f)", workflow.Tokens, workflow.Cost),
				Short: true,
			})
		}

		attachments = append(attachments, Attachment{
			Color:  "warning",
			Title:  "High-Usage Workflows",
			Fields: workflowFields,
		})
	}

	// Recommendations attachment
	var allRecommendations []string
	for _, workflow := range report.HighUsageWorkflows {
		allRecommendations = append(allRecommendations, workflow.Recommendations...)
	}
	allRecommendations = append(allRecommendations, report.RTKUtilization.Recommendations...)
	allRecommendations = append(allRecommendations, report.EffortOptimization.Recommendations...)

	if len(allRecommendations) > 0 {
		recommendationText := ""
		for i, rec := range allRecommendations {
			if i < 5 { // Limit to top 5 recommendations
				recommendationText += fmt.Sprintf("• %s\n", rec)
			}
		}

		attachments = append(attachments, Attachment{
			Color: "warning",
			Title: "Optimization Recommendations",
			Text:  recommendationText,
		})
	}

	slackMsg := SlackMessage{
		Text:        slackfmt.Normalize(text),
		Username:    "APPLEWORM Token Monitor",
		IconEmoji:   ":chart_with_upwards_trend:",
		Attachments: normalizeAttachments(attachments),
	}

	jsonData, err := json.Marshal(slackMsg)
	if err != nil {
		return fmt.Errorf("failed to marshal slack message: %w", err)
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to send slack message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack webhook returned status %d", resp.StatusCode)
	}

	return nil
}

// SendDailyUsageSummary sends a daily usage summary to Slack
func SendDailyUsageSummary(webhookURL string, usage *DailyUsage) error {
	if webhookURL == "" {
		return fmt.Errorf("slack webhook URL not configured")
	}

	// Calculate savings percentage
	savingsRate := 0.0
	if usage.TotalTokens > 0 {
		savingsRate = float64(usage.RTKSavings) / float64(usage.TotalTokens) * 100
	}

	text := fmt.Sprintf(`📅 **Daily Token Usage Summary** - %s

**Total Tokens**: %d
**Cost**: €%.2f
**RTK Savings**: %d tokens (%.1f%% saved)
**Cost Saved**: €%.2f

**Efficiency Score**: %s`,
		usage.Date,
		usage.TotalTokens,
		usage.CostEUR,
		usage.RTKSavings,
		savingsRate,
		float64(usage.RTKSavings)*0.002, // Assuming ~€0.002 per token
		func() string {
			if savingsRate > 60 {
				return "🟢 Excellent (60%+ savings)"
			} else if savingsRate > 30 {
				return "🟡 Good (30%+ savings)"
			} else {
				return "🔴 Needs improvement (<30% savings)"
			}
		}())

	slackMsg := SlackMessage{
		Text:      slackfmt.Normalize(text),
		Username:  "APPLEWORM Token Monitor",
		IconEmoji: ":calendar:",
	}

	jsonData, err := json.Marshal(slackMsg)
	if err != nil {
		return fmt.Errorf("failed to marshal slack message: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to send slack message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack webhook returned status %d", resp.StatusCode)
	}

	return nil
}

func normalizeAttachments(attachments []Attachment) []Attachment {
	for i := range attachments {
		attachments[i].Title = slackfmt.Normalize(attachments[i].Title)
		attachments[i].Text = slackfmt.Normalize(attachments[i].Text)
		for j := range attachments[i].Fields {
			attachments[i].Fields[j].Title = slackfmt.Normalize(attachments[i].Fields[j].Title)
			attachments[i].Fields[j].Value = slackfmt.Normalize(attachments[i].Fields[j].Value)
		}
		if attachments[i].Text != "" || len(attachments[i].Fields) > 0 {
			attachments[i].MrkdwnIn = []string{"text", "fields"}
		}
	}
	return attachments
}
