package types

import (
	"encoding/json"
	"testing"
)

// TestAttackVector_JSON tests marshaling and unmarshaling of AttackVector
func TestAttackVector_JSON(t *testing.T) {
	av := AttackVector{
		Name:             "Sandbox Escape",
		Category:         "privilege_escalation",
		EstimatedPayload: 50000,
		Confidence:       0.75,
		Components:       []string{"AppKit", "IOKit"},
	}

	// Test marshaling
	data, err := json.Marshal(av)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	// Test unmarshaling
	var av2 AttackVector
	err = json.Unmarshal(data, &av2)
	if err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if av2.Name != av.Name || av2.EstimatedPayload != av.EstimatedPayload {
		t.Errorf("Roundtrip failed: %+v != %+v", av, av2)
	}

	// Test PriorityScore
	score := av.PriorityScore()
	expectedScore := 0.75 * 50000 // confidence * payload
	if score != expectedScore {
		t.Errorf("PriorityScore mismatch: got %f, expected %f", score, expectedScore)
	}
}

// TestHuntingPhase_String tests string representation of HuntingPhase
func TestHuntingPhase_String(t *testing.T) {
	tests := []struct {
		phase HuntingPhase
		want  string
	}{
		{PhaseReconnaissance, "Reconnaissance"},
		{PhaseSignalDetection, "SignalDetection"},
		{PhaseDeepAnalysis, "DeepAnalysis"},
		{PhaseExploitation, "Exploitation"},
	}

	for _, tt := range tests {
		got := tt.phase.String()
		if got != tt.want {
			t.Errorf("HuntingPhase.String() = %q, want %q", got, tt.want)
		}
	}
}

// TestCellStatus_String tests string representation of CellStatus
func TestCellStatus_String(t *testing.T) {
	tests := []struct {
		status CellStatus
		want   string
	}{
		{StatusPending, "pending"},
		{StatusInvestigating, "investigating"},
		{StatusPromising, "promising"},
		{StatusCompleted, "completed"},
		{StatusDeadEnd, "dead_end"},
	}

	for _, tt := range tests {
		got := tt.status.String()
		if got != tt.want {
			t.Errorf("CellStatus.String() = %q, want %q", got, tt.want)
		}
	}

	// Test unknown status
	unknown := CellStatus("unknown_value")
	if unknown.String() != "unknown" {
		t.Errorf("CellStatus.String() for unknown = %q, want %q", unknown.String(), "unknown")
	}
}

// TestDecisionResult_Logic tests DecisionResult decision logic
func TestDecisionResult_Logic(t *testing.T) {
	dr := DecisionResult{
		Decision:      "escalate_to_exploitation",
		Confidence:    0.92,
		Reasoning:     "Signal strength > threshold",
		RecommendedPhase: PhaseExploitation,
	}

	if dr.Decision == "" {
		t.Error("DecisionResult.Decision should not be empty")
	}
	if dr.Confidence < 0.0 || dr.Confidence > 1.0 {
		t.Error("DecisionResult.Confidence out of range")
	}
	if dr.RecommendedPhase == "" {
		t.Error("DecisionResult.RecommendedPhase should not be empty")
	}
}

// TestDecisionResult_ShouldContinue tests ShouldContinue method
func TestDecisionResult_ShouldContinue(t *testing.T) {
	tests := []struct {
		decision string
		want     bool
	}{
		{"CONTINUE", true},
		{"continue", false},
		{"escalate", false},
		{"pivot", false},
		{"descope", false},
		{"", false},
	}

	for _, tt := range tests {
		dr := DecisionResult{
			Decision: tt.decision,
		}
		got := dr.ShouldContinue()
		if got != tt.want {
			t.Errorf("DecisionResult.ShouldContinue() for %q = %v, want %v", tt.decision, got, tt.want)
		}
	}
}
