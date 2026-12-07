package intelligence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCVE_JSONSerialization(t *testing.T) {
	cve := &CVE{
		ID:          "CVE-2024-12345",
		Published:   time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC),
		Modified:    time.Date(2024, 1, 20, 0, 0, 0, 0, time.UTC),
		Description: "Test vulnerability",
		Severity:    "high",
		CVSSScore:   7.8,
		CWE:         []string{"CWE-787"},
		Category:    "privilege_escalation",
		VulnClass:   "Buffer Overflow",
	}

	data, err := json.Marshal(cve)
	assert.NoError(t, err)

	var parsed CVE
	err = json.Unmarshal(data, &parsed)
	assert.NoError(t, err)
	assert.Equal(t, cve.ID, parsed.ID)
	assert.Equal(t, cve.Severity, parsed.Severity)
	assert.Equal(t, cve.CVSSScore, parsed.CVSSScore)
}

func TestCVETarget_BasicFields(t *testing.T) {
	now := time.Now()
	target := &CVETarget{
		CVE: CVE{
			ID:       "CVE-2024-12345",
			Category: "privilege_escalation",
		},
		HuntingPriority: 0.85,
		LastHunted:      &now,
	}

	assert.Equal(t, "CVE-2024-12345", target.ID)
	assert.Equal(t, 0.85, target.HuntingPriority)
	assert.NotNil(t, target.LastHunted)
}

func TestTargetCriteria_Validation(t *testing.T) {
	criteria := TargetCriteria{
		Categories:    []string{"privilege_escalation", "sandbox_escape"},
		MinPayout:     50000,
		MaxAge:        180,
		AppleSpecific: true,
		Platforms:     []string{"macOS", "iOS"},
	}

	assert.Equal(t, 2, len(criteria.Categories))
	assert.Equal(t, float64(50000), criteria.MinPayout)
	assert.True(t, criteria.AppleSpecific)
}

func TestCVEMatch_Confidence(t *testing.T) {
	match := CVEMatch{
		CVEID:           "CVE-2024-12345",
		Confidence:      0.85,
		MatchReason:     "Pattern match in description",
		VulnClass:       "Buffer Overflow",
		HuntingPriority: 75000,
	}

	assert.GreaterOrEqual(t, match.Confidence, 0.0)
	assert.LessOrEqual(t, match.Confidence, 1.0)
	assert.NotEmpty(t, match.CVEID)
}

func TestCVE_ValidateCVSS(t *testing.T) {
	tests := []struct {
		name     string
		score    float64
		expected bool
	}{
		{"Valid low score", 3.5, true},
		{"Valid medium score", 5.0, true},
		{"Valid high score", 8.7, true},
		{"Valid critical score", 9.8, true},
		{"Score zero", 0.0, true},
		{"Score ten", 10.0, true},
		{"Below range", -0.1, false},
		{"Above range", 10.1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cve := &CVE{CVSSScore: tt.score}
			assert.Equal(t, tt.expected, cve.ValidateCVSS())
		})
	}
}

func TestCVEMatch_ValidateConfidence(t *testing.T) {
	tests := []struct {
		name       string
		confidence float64
		expected   bool
	}{
		{"Valid low confidence", 0.1, true},
		{"Valid medium confidence", 0.5, true},
		{"Valid high confidence", 0.95, true},
		{"Confidence zero", 0.0, true},
		{"Confidence one", 1.0, true},
		{"Below range", -0.01, false},
		{"Above range", 1.01, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match := &CVEMatch{Confidence: tt.confidence}
			assert.Equal(t, tt.expected, match.ValidateConfidence())
		})
	}
}

func TestCircuitState_String(t *testing.T) {
	tests := []struct {
		name     string
		state    CircuitState
		expected string
	}{
		{"Closed circuit", CircuitClosed, "closed"},
		{"Open circuit", CircuitOpen, "open"},
		{"Half open circuit", CircuitHalfOpen, "half_open"},
		{"Invalid state", CircuitState(99), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.state.String())
		})
	}
}

func TestSyncStatus_IsSyncHealthy(t *testing.T) {
	tests := []struct {
		name            string
		isHealthy       bool
		syncStatus      string
		expectedHealthy bool
	}{
		{"Both healthy", true, "success", true},
		{"Not healthy but success", false, "success", false},
		{"Healthy but failed", true, "failure", false},
		{"Neither", false, "failure", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ss := &SyncStatus{
				IsHealthy:  tt.isHealthy,
				SyncStatus: tt.syncStatus,
			}
			assert.Equal(t, tt.expectedHealthy, ss.IsSyncHealthy())
		})
	}
}

func TestSyncStatus_RequiresSync(t *testing.T) {
	tests := []struct {
		name              string
		nextScheduledSync time.Time
		expectedRequires  bool
	}{
		{
			"Zero time requires sync",
			time.Time{},
			true,
		},
		{
			"Past time requires sync",
			time.Now().Add(-1 * time.Hour),
			true,
		},
		{
			"Future time doesn't require sync",
			time.Now().Add(1 * time.Hour),
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ss := &SyncStatus{NextScheduledSync: tt.nextScheduledSync}
			assert.Equal(t, tt.expectedRequires, ss.RequiresSync())
		})
	}
}

func TestCVEMatch_PriorityScore(t *testing.T) {
	match := CVEMatch{
		Confidence:      0.9,
		HuntingPriority: 75000,
	}

	expectedScore := 0.9 * 75000
	assert.Equal(t, expectedScore, match.PriorityScore())
}

func TestValidationResult_SIPStatus(t *testing.T) {
	result := &ValidationResult{
		CVEID:     "CVE-2024-12345",
		IsValid:   true,
		SIPStatus: "on",
	}

	assert.Equal(t, "CVE-2024-12345", result.CVEID)
	assert.True(t, result.IsValid)
	assert.Equal(t, "on", result.SIPStatus)
}

func TestExploitIntelligence_ChainableVulns(t *testing.T) {
	intel := &ExploitIntelligence{
		CVEID:         "CVE-2024-12345",
		ChainableWith: []string{"CVE-2024-54321", "CVE-2024-99999"},
	}

	assert.Equal(t, 2, len(intel.ChainableWith))
	assert.Contains(t, intel.ChainableWith, "CVE-2024-54321")
}

func TestHuntingIntelligence_Complete(t *testing.T) {
	intel := &HuntingIntelligence{
		SessionID: "hunt-session-001",
		Criteria: TargetCriteria{
			Categories:    []string{"privilege_escalation"},
			MinPayout:     50000,
			AppleSpecific: true,
		},
		CircuitBreakers: make(map[string]CircuitState),
	}

	assert.Equal(t, "hunt-session-001", intel.SessionID)
	assert.NotNil(t, intel.CircuitBreakers)
}

func TestCVE_RequiredFields(t *testing.T) {
	cve := &CVE{
		ID:                 "CVE-2024-40866",
		Published:          time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC),
		Modified:           time.Date(2024, 3, 20, 0, 0, 0, 0, time.UTC),
		Description:        "IOKit privilege escalation",
		Severity:           "critical",
		CVSSScore:          9.8,
		CWE:                []string{"CWE-787", "CWE-120"},
		Category:           "privilege_escalation",
		EstimatedPayout:    150000,
		AffectedComponents: []string{"IOKit", "Kernel"},
		VulnClass:          "Memory Corruption",
		AffectedPlatforms:  []string{"macOS", "iOS"},
		VariantIndicators:  []string{"memory boundary check", "IOKit handler"},
		PatchStatus:        "patched",
		VendorAdvisory:     "ATSB-2024-001",
		SourceAPI:          "nvd",
	}

	// Verify all required fields are present
	assert.Equal(t, "CVE-2024-40866", cve.ID)
	assert.False(t, cve.Published.IsZero())
	assert.False(t, cve.Modified.IsZero())
	assert.Equal(t, "IOKit privilege escalation", cve.Description)
	assert.Equal(t, "critical", cve.Severity)
	assert.Equal(t, 9.8, cve.CVSSScore)
	assert.Equal(t, 2, len(cve.CWE))
	assert.Equal(t, "privilege_escalation", cve.Category)
	assert.Equal(t, 150000.0, cve.EstimatedPayout)
	assert.Equal(t, "Memory Corruption", cve.VulnClass)
	assert.Equal(t, 2, len(cve.AffectedPlatforms))
	assert.Equal(t, "patched", cve.PatchStatus)
	assert.Equal(t, "ATSB-2024-001", cve.VendorAdvisory)
	assert.Equal(t, "nvd", cve.SourceAPI)
}
