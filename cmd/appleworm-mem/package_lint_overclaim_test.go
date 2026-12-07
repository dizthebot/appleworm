package main

import (
	"strings"
	"testing"
)

func TestPackageOverclaimImpactIssues(t *testing.T) {
	yes := true
	cases := []struct {
		name      string
		text      string
		claims    *packageClaims
		wantMatch string // substring of an expected issue; "" => expect no issues
	}{
		{"sandbox-escape-unsupported", "App-Sandbox escape to unauthenticated privileged writes", &packageClaims{SandboxImpact: "authorization-bypass"}, "sandbox escape"},
		{"sandbox-escape-ok-with-privesc", "demonstrates a sandbox escape", &packageClaims{UserPrivesc: &yes}, ""},
		{"rce-unsupported", "yields arbitrary code execution", &packageClaims{SandboxImpact: "authorization-bypass"}, "code execution"},
		{"arbitrary-rw-unsupported", "an arbitrary write primitive", &packageClaims{SandboxImpact: "authorization-bypass"}, "arbitrary read/write"},
		{"honest-moderate-clean", "a confused-deputy authorization bypass with no corruption primitive", &packageClaims{SandboxImpact: "authorization-bypass"}, ""},
		// A target_flag: not_applicable justification that NAMES the primitives it is NOT,
		// so the negated occurrences must not read as overclaims.
		{"negated-kernel-rw-and-pac", "target_flag: not_applicable because this is a userland confused-deputy arbitrary-file-write logic bug, not kernel R/W, PAC/PC, or TCC.db mutation.", &packageClaims{SandboxImpact: "victim-sensitive-data"}, ""},
		{"negated-no-kernel-write", "there is no kernel write and no PAC bypass here", &packageClaims{SandboxImpact: "authorization-bypass"}, ""},
		// A genuine (un-negated) mention in the same text still trips.
		{"positive-kernel-write-amid-negation", "not a kernel read, but the primitive is an arbitrary kernel write", &packageClaims{SandboxImpact: "authorization-bypass"}, "kernel primitive"},
		// "not_applicable" alone must NOT be read as a negation (no " not " token).
		{"not-applicable-still-fires", "target_flag: not_applicable; the bug reaches an arbitrary kernel write", &packageClaims{SandboxImpact: "authorization-bypass", TargetFlag: "not_applicable"}, "kernel primitive"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := packageOverclaimImpactIssues("apple/REPORT.md", c.text, c.claims)
			if c.wantMatch == "" {
				if len(got) != 0 {
					t.Fatalf("want no issues, got %v", got)
				}
				return
			}
			for _, g := range got {
				if strings.Contains(g, c.wantMatch) {
					return
				}
			}
			t.Fatalf("want an issue containing %q, got %v", c.wantMatch, got)
		})
	}
}
