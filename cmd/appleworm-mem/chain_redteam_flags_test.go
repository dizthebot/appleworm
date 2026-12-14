package main

import (
	"strings"
	"testing"
)

func TestValidateObserveRedTeamFlags(t *testing.T) {
	if msg := validateObserveRedTeamFlags("none", "default", "silent", "quicklook", "on", "none-needed"); msg != "" {
		t.Fatalf("valid values rejected: %s", msg)
	}
	if msg := validateObserveRedTeamFlags("", "", "", "", "", ""); msg != "" {
		t.Fatalf("empty must be valid: %s", msg)
	}
	if msg := validateObserveRedTeamFlags("", "", "", "carrier-pigeon", "", ""); !strings.Contains(msg, "-delivery") || !strings.Contains(msg, "quicklook") {
		t.Fatalf("invalid delivery must name the flag and the vocabulary: %q", msg)
	}
	if msg := validateObserveRedTeamFlags("two-click", "", "", "", "", ""); !strings.Contains(msg, "-interaction") {
		t.Fatalf("invalid interaction: %q", msg)
	}
}
