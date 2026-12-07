package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestNormalizeModelBackend(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"claude", "claude"},
		{"Claude-Code", "claude"},
		{"codex", "codex"},
		{"k3", "k3"},
		{"kimi-k3", "k3"},
		{"venice", "venice"},
		{"venice-ai", "venice"},
		{"deepseek-v4-1-flash-uncensored", "venice"},
		{"gemma-4-uncensored", "venice"},
		{"qwen-3-8-27b", "venice"},
		{"mlx", "mlx"},
		{"human", "human"},
		{"unknown", ""},
		{"", ""},
	}
	for _, tc := range cases {
		got := learning.NormalizeModelBackend(tc.in)
		if got != tc.want {
			t.Errorf("NormalizeModelBackend(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestModelAgreementRecordDeduplicatesAndCounts(t *testing.T) {
	rec, err := learning.RecordModelAgreement(learning.ModelAgreementRecord{
		Lead:     "test-lead-model-agreement",
		Surface:  "fuzz:test",
		Build:    "26A00000a",
		Verdict:  "agree-admit",
		Backends: []string{"claude", "codex", "claude", "mlx", ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Backends) != 3 {
		t.Fatalf("expected 3 backends, got %v", rec.Backends)
	}
	if rec.AgreedCount != 3 {
		t.Fatalf("expected agreed_count=3, got %d", rec.AgreedCount)
	}

	// A single-backend agree-admit must not satisfy the gate.
	if learning.ModelAgreementSatisfied("test-lead-model-agreement-single", "26A00000a") {
		t.Fatal("single-backend record should not satisfy")
	}

	_, err = learning.RecordModelAgreement(learning.ModelAgreementRecord{
		Lead:     "test-lead-model-agreement-single",
		Build:    "26A00000a",
		Verdict:  "agree-admit",
		Backends: []string{"claude"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if learning.ModelAgreementSatisfied("test-lead-model-agreement-single", "26A00000a") {
		t.Fatal("single-backend record should not satisfy")
	}

	// Two distinct backends should satisfy.
	_, err = learning.RecordModelAgreement(learning.ModelAgreementRecord{
		Lead:     "test-lead-model-agreement-two",
		Build:    "26A00000a",
		Verdict:  "agree-admit",
		Backends: []string{"claude", "codex"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !learning.ModelAgreementSatisfied("test-lead-model-agreement-two", "26A00000a") {
		t.Fatal("two-backend agree-admit should satisfy")
	}

	// disagree verdict should not satisfy.
	_, err = learning.RecordModelAgreement(learning.ModelAgreementRecord{
		Lead:     "test-lead-model-agreement-disagree",
		Build:    "26A00000a",
		Verdict:  "disagree",
		Backends: []string{"claude", "codex"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if learning.ModelAgreementSatisfied("test-lead-model-agreement-disagree", "26A00000a") {
		t.Fatal("disagree verdict should not satisfy")
	}
}
