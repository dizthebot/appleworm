package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestNormalizeFalsifierVerdict(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"admit-verification", "admit-verification"},
		{"admit", "admit-verification"},
		{"disproved_guard", "disproved-guard"},
		{"self-boundary", "disproved-self-boundary"},
		{"hold", "hold-insufficient-evidence"},
		{"unknown", ""},
	}
	for _, tc := range cases {
		got := learning.NormalizeFalsifierVerdict(tc.in)
		if got != tc.want {
			t.Errorf("NormalizeFalsifierVerdict(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFalsifierVerdictAdmission(t *testing.T) {
	_, err := learning.RecordFalsifierVerdict(learning.FalsifierVerdict{
		Lead:    "test-falsifier-admit",
		Build:   "26A00000a",
		Verdict: "admit-verification",
		Reason:  "no guard found",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !learning.FalsifierVerdictAdmits("test-falsifier-admit", "26A00000a") {
		t.Fatal("expected admission")
	}
	if learning.FalsifierVerdictAdmits("test-falsifier-admit", "26B00000b") {
		t.Fatal("build mismatch must not admit")
	}

	_, err = learning.RecordFalsifierVerdict(learning.FalsifierVerdict{
		Lead:    "test-falsifier-disproved",
		Build:   "26A00000a",
		Verdict: "disproved-guard",
		Reason:  "bLength check present",
	})
	if err != nil {
		t.Fatal(err)
	}
	if learning.FalsifierVerdictAdmits("test-falsifier-disproved", "26A00000a") {
		t.Fatal("disproved verdict must not admit")
	}
}
