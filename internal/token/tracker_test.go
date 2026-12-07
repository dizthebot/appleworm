package token

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateOptimizationReportKeepsRTKConfigWithoutUsage(t *testing.T) {
	tracker, err := NewTokenTracker(&Config{
		CostPerToken: 0.002,
		RTKEnabled:   true,
		RTKAvailable: true,
	}, filepath.Join(t.TempDir(), "usage.json"))
	require.NoError(t, err)

	report := tracker.GenerateOptimizationReport()

	assert.True(t, report.RTKUtilization.Enabled)
	assert.True(t, report.RTKUtilization.Available)
	assert.Zero(t, report.RTKUtilization.TotalTokens)
	assert.Empty(t, report.RTKUtilization.Recommendations)
}

func TestGenerateOptimizationReportRecommendsRTKAfterUsage(t *testing.T) {
	tracker, err := NewTokenTracker(&Config{
		CostPerToken: 0.002,
		RTKEnabled:   true,
		RTKAvailable: true,
	}, filepath.Join(t.TempDir(), "usage.json"))
	require.NoError(t, err)

	err = tracker.TrackUsage(context.Background(), TokenUsageEvent{
		WorkflowType: "HuntingWorkflow",
		ActivityType: "ExecuteHunt",
		Tokens:       1000,
		RTKSavings:   0,
	})
	require.NoError(t, err)

	report := tracker.GenerateOptimizationReport()

	assert.Equal(t, 1000, report.RTKUtilization.TotalTokens)
	assert.Equal(t, 2.0, report.RTKUtilization.TotalCostEUR)
	assert.Zero(t, report.RTKUtilization.SavingsRate)
	assert.NotEmpty(t, report.RTKUtilization.Recommendations)
}

func TestGenerateOptimizationReportReportsUnavailableRTK(t *testing.T) {
	tracker, err := NewTokenTracker(&Config{
		CostPerToken: 0.002,
		RTKEnabled:   true,
	}, filepath.Join(t.TempDir(), "usage.json"))
	require.NoError(t, err)

	err = tracker.TrackUsage(context.Background(), TokenUsageEvent{
		WorkflowType: "hunt:yield-escalation",
		ActivityType: "prompt",
		Tokens:       1000,
	})
	require.NoError(t, err)

	report := tracker.GenerateOptimizationReport()

	assert.True(t, report.RTKUtilization.Enabled)
	assert.False(t, report.RTKUtilization.Available)
	assert.Contains(t, report.RTKUtilization.Recommendations, "Install RTK or set APPLEWORM_RTK_BIN on the runtime host before expecting RTK savings")
}

func TestTokenTrackerRecoversStoreWithTrailingNumberFragment(t *testing.T) {
	store := filepath.Join(t.TempDir(), "usage.json")
	// Production corruption: a partial rewrite left a trailing number fragment
	// ("54+02:00") after a complete valid JSON object. json.Unmarshal rejects this
	// because the trailing number looks like a second top-level value.
	corrupt := []byte(`{
  "daily_usage": {},
  "total_usage": {
    "total_tokens": 456,
    "top_workflows": {"hunt": 456},
    "top_activities": {"prompt": 456},
    "optimization_stats": {},
    "last_updated": "2026-07-24T01:00:23.856049+02:00"
  }
}54+02:00"
  }
}`)
	require.NoError(t, os.WriteFile(store, corrupt, 0o644))

	tracker, err := NewTokenTracker(&Config{RTKEnabled: true}, store)
	require.NoError(t, err)
	require.Equal(t, 456, tracker.GetTotalUsage().TotalTokens)

	err = tracker.TrackUsage(context.Background(), TokenUsageEvent{
		WorkflowType: "hunt",
		ActivityType: "prompt",
		Tokens:       1,
	})
	require.NoError(t, err)

	repaired, err := os.ReadFile(store)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(repaired, &decoded))
}

func TestTokenTrackerRecoversStoreWithTrailingGarbageAndRewritesCleanJSON(t *testing.T) {
	store := filepath.Join(t.TempDir(), "usage.json")
	corrupt := []byte(`{
  "daily_usage": {},
  "total_usage": {
    "total_tokens": 123,
    "top_workflows": {"hunt": 123},
    "top_activities": {"prompt": 123},
    "optimization_stats": {},
    "last_updated": "2026-06-30T00:00:00Z"
  }
}
}
`)
	require.NoError(t, os.WriteFile(store, corrupt, 0o644))

	tracker, err := NewTokenTracker(&Config{RTKEnabled: true}, store)
	require.NoError(t, err)
	require.Equal(t, 123, tracker.GetTotalUsage().TotalTokens)

	err = tracker.TrackUsage(context.Background(), TokenUsageEvent{
		WorkflowType: "hunt",
		ActivityType: "prompt",
		Tokens:       1,
	})
	require.NoError(t, err)

	repaired, err := os.ReadFile(store)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(repaired, &decoded))
}
