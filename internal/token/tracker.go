package token

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// TokenTracker manages token usage across APPLEWORM operations
type TokenTracker struct {
	mu         sync.RWMutex
	dailyUsage map[string]*DailyUsage
	totalUsage *TotalUsage
	config     *Config
	storePath  string
}

// Config contains token tracking configuration
type Config struct {
	MaxDailyTokens     int     `json:"max_daily_tokens"`
	CostPerToken       float64 `json:"cost_per_token"`       // EUR per token
	CostAlertThreshold float64 `json:"cost_alert_threshold"` // EUR threshold for alerts
	RTKEnabled         bool    `json:"rtk_enabled"`
	RTKAvailable       bool    `json:"rtk_available"`
	SlackWebhook       string  `json:"slack_webhook"`
}

// DailyUsage tracks token usage for a specific day
type DailyUsage struct {
	Date             string                    `json:"date"`
	TotalTokens      int                       `json:"total_tokens"`
	CostEUR          float64                   `json:"cost_eur"`
	ByWorkflow       map[string]*WorkflowUsage `json:"by_workflow"`
	ByActivity       map[string]*ActivityUsage `json:"by_activity"`
	RTKSavings       int                       `json:"rtk_savings"`       // Tokens saved via RTK
	OptimizationWins map[string]int            `json:"optimization_wins"` // Optimization strategy → tokens saved
}

// WorkflowUsage tracks usage within a specific workflow
type WorkflowUsage struct {
	Executions    int       `json:"executions"`
	TotalTokens   int       `json:"total_tokens"`
	AverageTokens int       `json:"average_tokens"`
	CostEUR       float64   `json:"cost_eur"`
	LastExecution time.Time `json:"last_execution"`
}

// ActivityUsage tracks usage within a specific activity
type ActivityUsage struct {
	Executions    int     `json:"executions"`
	TotalTokens   int     `json:"total_tokens"`
	AverageTokens int     `json:"average_tokens"`
	CostEUR       float64 `json:"cost_eur"`
	EffortLevel   string  `json:"effort_level"` // "low", "medium", "max"
	RTKUsed       bool    `json:"rtk_used"`
}

// TotalUsage tracks cumulative usage across all time
type TotalUsage struct {
	TotalTokens       int            `json:"total_tokens"`
	TotalCostEUR      float64        `json:"total_cost_eur"`
	TotalRTKSavings   int            `json:"total_rtk_savings"`
	DaysTracked       int            `json:"days_tracked"`
	TopWorkflows      map[string]int `json:"top_workflows"`      // workflow → tokens
	TopActivities     map[string]int `json:"top_activities"`     // activity → tokens
	OptimizationStats map[string]int `json:"optimization_stats"` // strategy → total savings
	LastUpdated       time.Time      `json:"last_updated"`
}

// TokenUsageEvent represents a single token usage event
type TokenUsageEvent struct {
	Timestamp    time.Time `json:"timestamp"`
	WorkflowType string    `json:"workflow_type"`
	ActivityType string    `json:"activity_type"`
	Tokens       int       `json:"tokens"`
	EffortLevel  string    `json:"effort_level"`
	RTKUsed      bool      `json:"rtk_used"`
	RTKSavings   int       `json:"rtk_savings"`
	Operation    string    `json:"operation"`    // "claude_code", "analysis", "generation"
	Optimization string    `json:"optimization"` // Applied optimization strategy
}

// NewTokenTracker creates a new token tracker
func NewTokenTracker(config *Config, storePath string) (*TokenTracker, error) {
	tracker := &TokenTracker{
		dailyUsage: make(map[string]*DailyUsage),
		totalUsage: &TotalUsage{
			TopWorkflows:      make(map[string]int),
			TopActivities:     make(map[string]int),
			OptimizationStats: make(map[string]int),
		},
		config:    config,
		storePath: storePath,
	}

	// Load existing data
	if err := tracker.load(); err != nil {
		return nil, fmt.Errorf("failed to load token data: %w", err)
	}

	return tracker, nil
}

// TrackUsage records a token usage event
func (t *TokenTracker) TrackUsage(ctx context.Context, event TokenUsageEvent) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	today := time.Now().Format("2006-01-02")

	// Initialize daily usage if needed
	if t.dailyUsage[today] == nil {
		t.dailyUsage[today] = &DailyUsage{
			Date:             today,
			ByWorkflow:       make(map[string]*WorkflowUsage),
			ByActivity:       make(map[string]*ActivityUsage),
			OptimizationWins: make(map[string]int),
		}
	}

	daily := t.dailyUsage[today]
	cost := float64(event.Tokens) * t.config.CostPerToken

	// Update daily totals
	daily.TotalTokens += event.Tokens
	daily.CostEUR += cost
	daily.RTKSavings += event.RTKSavings

	// Track optimization wins
	if event.Optimization != "" {
		daily.OptimizationWins[event.Optimization] += event.RTKSavings
	}

	// Update workflow usage
	if daily.ByWorkflow[event.WorkflowType] == nil {
		daily.ByWorkflow[event.WorkflowType] = &WorkflowUsage{}
	}
	workflow := daily.ByWorkflow[event.WorkflowType]
	workflow.Executions++
	workflow.TotalTokens += event.Tokens
	workflow.AverageTokens = workflow.TotalTokens / workflow.Executions
	workflow.CostEUR += cost
	workflow.LastExecution = event.Timestamp

	// Update activity usage
	if daily.ByActivity[event.ActivityType] == nil {
		daily.ByActivity[event.ActivityType] = &ActivityUsage{}
	}
	activityUsage := daily.ByActivity[event.ActivityType]
	activityUsage.Executions++
	activityUsage.TotalTokens += event.Tokens
	activityUsage.AverageTokens = activityUsage.TotalTokens / activityUsage.Executions
	activityUsage.CostEUR += cost
	activityUsage.EffortLevel = event.EffortLevel
	activityUsage.RTKUsed = event.RTKUsed

	// Update total usage
	t.totalUsage.TotalTokens += event.Tokens
	t.totalUsage.TotalCostEUR += cost
	t.totalUsage.TotalRTKSavings += event.RTKSavings
	t.totalUsage.TopWorkflows[event.WorkflowType] += event.Tokens
	t.totalUsage.TopActivities[event.ActivityType] += event.Tokens
	if event.Optimization != "" {
		t.totalUsage.OptimizationStats[event.Optimization] += event.RTKSavings
	}
	t.totalUsage.LastUpdated = event.Timestamp

	// Check for cost alerts
	if daily.CostEUR > t.config.CostAlertThreshold {
		if err := t.sendCostAlert(ctx, daily); err != nil {
			log.Printf("token: failed to send cost alert: %v", err)
		}
	}

	// Check for daily limit
	if daily.TotalTokens > t.config.MaxDailyTokens {
		if err := t.sendDailyLimitAlert(ctx, daily); err != nil {
			log.Printf("token: failed to send daily limit alert: %v", err)
		}
	}

	// Save data
	if err := t.save(); err != nil {
		return fmt.Errorf("failed to save token data: %w", err)
	}

	return nil
}

// GetDailyUsage returns usage statistics for a specific day
func (t *TokenTracker) GetDailyUsage(date string) *DailyUsage {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.dailyUsage[date]
}

// GetTotalUsage returns cumulative usage statistics
func (t *TokenTracker) GetTotalUsage() *TotalUsage {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.totalUsage
}

// GenerateOptimizationReport analyzes usage patterns and suggests optimizations
func (t *TokenTracker) GenerateOptimizationReport() *OptimizationReport {
	t.mu.RLock()
	defer t.mu.RUnlock()

	report := &OptimizationReport{
		GeneratedAt: time.Now(),
		Period:      "Last 30 Days",
	}

	// Analyze top consumers
	for workflow, tokens := range t.totalUsage.TopWorkflows {
		if tokens > 10000 { // Focus on high-usage workflows
			report.HighUsageWorkflows = append(report.HighUsageWorkflows, WorkflowAnalysis{
				Name:            workflow,
				Tokens:          tokens,
				Cost:            float64(tokens) * t.config.CostPerToken,
				Recommendations: t.analyzeWorkflowOptimizations(workflow),
			})
		}
	}

	// RTK utilization analysis
	totalSavings := t.totalUsage.TotalRTKSavings
	totalTokens := t.totalUsage.TotalTokens
	report.RTKUtilization = RTKAnalysis{
		TotalTokens:     totalTokens,
		TotalCostEUR:    t.totalUsage.TotalCostEUR,
		TotalSavings:    totalSavings,
		Enabled:         t.config.RTKEnabled,
		Available:       t.config.RTKAvailable,
		Recommendations: t.analyzeRTKOptimizations(),
	}
	if totalTokens > 0 {
		report.RTKUtilization.SavingsRate = float64(totalSavings) / float64(totalTokens)
		report.RTKUtilization.SavingsCostEUR = float64(totalSavings) * t.config.CostPerToken
	}

	// Effort level analysis
	report.EffortOptimization = t.analyzeEffortLevels()

	return report
}

// OptimizationReport contains analysis and recommendations for token optimization
type OptimizationReport struct {
	GeneratedAt        time.Time          `json:"generated_at"`
	Period             string             `json:"period"`
	HighUsageWorkflows []WorkflowAnalysis `json:"high_usage_workflows"`
	RTKUtilization     RTKAnalysis        `json:"rtk_utilization"`
	EffortOptimization EffortAnalysis     `json:"effort_optimization"`
	MonthlyProjection  MonthlyProjection  `json:"monthly_projection"`
}

// WorkflowAnalysis contains analysis for a specific workflow
type WorkflowAnalysis struct {
	Name            string   `json:"name"`
	Tokens          int      `json:"tokens"`
	Cost            float64  `json:"cost"`
	Recommendations []string `json:"recommendations"`
}

// RTKAnalysis contains RTK utilization analysis
type RTKAnalysis struct {
	TotalTokens     int      `json:"total_tokens"`
	TotalCostEUR    float64  `json:"total_cost_eur"`
	TotalSavings    int      `json:"total_savings"`
	SavingsRate     float64  `json:"savings_rate"`
	SavingsCostEUR  float64  `json:"savings_cost_eur"`
	Enabled         bool     `json:"enabled"`
	Available       bool     `json:"available"`
	Recommendations []string `json:"recommendations"`
}

// EffortAnalysis contains Claude effort level analysis
type EffortAnalysis struct {
	MaxEffortUsage      int      `json:"max_effort_usage"`
	MediumEffortUsage   int      `json:"medium_effort_usage"`
	LowEffortUsage      int      `json:"low_effort_usage"`
	OptimalDistribution bool     `json:"optimal_distribution"`
	Recommendations     []string `json:"recommendations"`
}

// MonthlyProjection projects monthly costs based on current usage
type MonthlyProjection struct {
	ProjectedTokens   int     `json:"projected_tokens"`
	ProjectedCostEUR  float64 `json:"projected_cost_eur"`
	IsOverBudget      bool    `json:"is_over_budget"`
	DaysRemaining     int     `json:"days_remaining"`
	RecommendedBudget float64 `json:"recommended_budget"`
}

// analyzeWorkflowOptimizations provides optimization suggestions for a workflow
func (t *TokenTracker) analyzeWorkflowOptimizations(workflow string) []string {
	recommendations := []string{}

	// Specific workflow optimizations
	switch workflow {
	case "HuntingWorkflow":
		recommendations = append(recommendations, "Use RTK for repeated git/grep operations")
		recommendations = append(recommendations, "Cache vector analysis results")
		recommendations = append(recommendations, "Batch similar finding validations")
	case "GhidraAutomationWorkflow":
		recommendations = append(recommendations, "Pre-filter binaries by size/complexity")
		recommendations = append(recommendations, "Use medium effort for decompilation, max only for exploitation")
	case "ParallelHuntingWorkflow":
		recommendations = append(recommendations, "Optimize vector grouping to reduce redundant analysis")
		recommendations = append(recommendations, "Share analysis context between parallel agents")
	default:
		recommendations = append(recommendations, "Implement RTK for CLI operations")
		recommendations = append(recommendations, "Use appropriate Claude effort levels")
	}

	return recommendations
}

// analyzeRTKOptimizations provides RTK-specific optimization suggestions
func (t *TokenTracker) analyzeRTKOptimizations() []string {
	recommendations := []string{}

	if !t.config.RTKEnabled {
		recommendations = append(recommendations, "Enable RTK for 60-90% token savings on CLI operations")
		return recommendations
	}
	if !t.config.RTKAvailable {
		recommendations = append(recommendations, "Install RTK or set APPLEWORM_RTK_BIN on the runtime host before expecting RTK savings")
		return recommendations
	}

	if t.totalUsage.TotalTokens == 0 {
		return recommendations
	}

	savingsRate := float64(t.totalUsage.TotalRTKSavings) / float64(t.totalUsage.TotalTokens)
	if savingsRate < 0.3 { // Less than 30% savings suggests underutilization
		recommendations = append(recommendations, "Increase RTK usage - target 60%+ savings rate")
		recommendations = append(recommendations, "Use 'rtk git', 'rtk grep' instead of direct commands")
		recommendations = append(recommendations, "Enable RTK auto-rewriting in Claude Code hooks")
	}

	return recommendations
}

// analyzeEffortLevels provides effort level optimization suggestions
func (t *TokenTracker) analyzeEffortLevels() EffortAnalysis {
	analysis := EffortAnalysis{}

	// Count effort level usage across activities
	for _, daily := range t.dailyUsage {
		for _, activity := range daily.ByActivity {
			switch activity.EffortLevel {
			case "max":
				analysis.MaxEffortUsage += activity.TotalTokens
			case "medium":
				analysis.MediumEffortUsage += activity.TotalTokens
			case "low":
				analysis.LowEffortUsage += activity.TotalTokens
			}
		}
	}

	total := analysis.MaxEffortUsage + analysis.MediumEffortUsage + analysis.LowEffortUsage
	if total == 0 {
		return analysis
	}

	maxEffortRate := float64(analysis.MaxEffortUsage) / float64(total)

	// Optimal distribution: 20-30% max effort, 50-60% medium, 20-30% low
	analysis.OptimalDistribution = maxEffortRate > 0.15 && maxEffortRate < 0.35

	if maxEffortRate > 0.5 {
		analysis.Recommendations = append(analysis.Recommendations,
			"Reduce max effort usage - reserve for complex analysis only")
		analysis.Recommendations = append(analysis.Recommendations,
			"Use medium effort for most operations, max only for critical decisions")
	}

	if maxEffortRate < 0.1 {
		analysis.Recommendations = append(analysis.Recommendations,
			"Increase max effort for complex vulnerability analysis")
		analysis.Recommendations = append(analysis.Recommendations,
			"Use '--effort max' for Ghidra decompilation and exploit development")
	}

	return analysis
}

// sendCostAlert sends an alert when daily cost threshold is exceeded
func (t *TokenTracker) sendCostAlert(ctx context.Context, daily *DailyUsage) error {
	if t.config.SlackWebhook == "" {
		return nil
	}

	message := fmt.Sprintf(`⚠️ **DAILY COST ALERT**

**Date**: %s
**Current Cost**: €%.2f (threshold: €%.2f)
**Tokens Used**: %d
**RTK Savings**: %d tokens (€%.2f saved)

**Top Consumers Today**:
%s

**Recommendations**: Review high-usage workflows and enable more optimizations`,
		daily.Date, daily.CostEUR, t.config.CostAlertThreshold,
		daily.TotalTokens, daily.RTKSavings,
		float64(daily.RTKSavings)*t.config.CostPerToken,
		t.formatTopConsumers(daily))

	return SendSlackAlert(t.config.SlackWebhook, message)
}

// sendDailyLimitAlert sends an alert when daily token limit is exceeded
func (t *TokenTracker) sendDailyLimitAlert(ctx context.Context, daily *DailyUsage) error {
	if t.config.SlackWebhook == "" {
		return nil
	}

	message := fmt.Sprintf(`🚨 **DAILY LIMIT EXCEEDED**

**Date**: %s
**Tokens Used**: %d (limit: %d)
**Cost**: €%.2f

**Action Required**: Review optimization opportunities or increase daily limit`,
		daily.Date, daily.TotalTokens, t.config.MaxDailyTokens, daily.CostEUR)

	return SendSlackAlert(t.config.SlackWebhook, message)
}

// formatTopConsumers creates a formatted string of top token consumers
func (t *TokenTracker) formatTopConsumers(daily *DailyUsage) string {
	var result string
	for workflow, usage := range daily.ByWorkflow {
		if usage.TotalTokens > 1000 {
			result += fmt.Sprintf("• %s: %d tokens (€%.2f)\n",
				workflow, usage.TotalTokens, usage.CostEUR)
		}
	}
	if result == "" {
		result = "• No major consumers today"
	}
	return result
}

// load reads token data from storage. If the file is corrupt (e.g. partial write
// left trailing bytes), it moves the corrupt file aside and starts fresh so the
// tracker remains usable and the next save rebuilds a valid store.
func (t *TokenTracker) load() error {
	data, err := os.ReadFile(t.storePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // File doesn't exist yet, start fresh
		}
		return err
	}

	var stored struct {
		DailyUsage map[string]*DailyUsage `json:"daily_usage"`
		TotalUsage *TotalUsage            `json:"total_usage"`
	}

	if err := unmarshalTokenStore(data, &stored); err != nil {
		// Corrupt store: preserve it for forensics and reset so the daemon stays up.
		backupPath := t.storePath + ".corrupt." + time.Now().Format("20060102-150405")
		_ = os.WriteFile(backupPath, data, 0o644)
		log.Printf("token: store %q corrupt (%v); reset to empty, backup at %q", t.storePath, err, backupPath)
		return nil
	}

	if stored.DailyUsage != nil {
		t.dailyUsage = stored.DailyUsage
	}
	if stored.TotalUsage != nil {
		t.totalUsage = stored.TotalUsage
	}

	return nil
}

func unmarshalTokenStore(data []byte, stored any) error {
	if err := json.Unmarshal(data, stored); err == nil {
		return nil
	}
	// json.Unmarshal failed (trailing corruption after a valid object). Recover the
	// first valid JSON value so a partial write does not brick the tracker; the next
	// save will rewrite a clean file. We intentionally ignore anything after the first
	// decoded value, whether it is invalid fragments or an accidental second value.
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(stored); err != nil {
		return err
	}
	return nil
}

// save writes token data to storage atomically: write to a temp file in the same
// directory, fsync it, then rename over the target. This prevents the corruption
// seen when a process is killed mid-write and leaves trailing bytes after valid JSON.
func (t *TokenTracker) save() error {
	data := struct {
		DailyUsage map[string]*DailyUsage `json:"daily_usage"`
		TotalUsage *TotalUsage            `json:"total_usage"`
	}{
		DailyUsage: t.dailyUsage,
		TotalUsage: t.totalUsage,
	}

	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(t.storePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "usage.json.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(jsonData); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, t.storePath); err != nil {
		cleanup()
		return err
	}
	return nil
}
