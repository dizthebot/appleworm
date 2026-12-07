package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// TestAppleCVEKernelInfoLeakRouteSurvivesVulnClassDrift is the RED/GREEN pair for routing a
// kernel-side information-disclosure row to info-leak-aslr on the TYPED category field instead of a
// second free-text conjunct. The first case is the drift shape that sent CVE-2026-84622 to
// kernel-groom-matrix; the rest are negative guards proving neighbouring routes are unchanged.
func TestAppleCVEKernelInfoLeakRouteSurvivesVulnClassDrift(t *testing.T) {
	cases := []struct {
		name string
		row  intelligence.AppleCVEMatrixRow
		want string
	}{
		{
			name: "canonical kernel disclosure class",
			row:  intelligence.AppleCVEMatrixRow{Component: "Kernel", Category: "information_disclosure", VulnClass: "kernel memory disclosure", Impact: "An app may be able to read kernel memory"},
			want: "info-leak-aslr",
		},
		{
			name: "vuln_class wording drifts but category is still the disclosure enum",
			row:  intelligence.AppleCVEMatrixRow{Component: "Kernel", Category: "information_disclosure", VulnClass: "information disclosure", Impact: "An app with root privileges may be able to read uninitialized kernel memory"},
			want: "info-leak-aslr",
		},
		{
			name: "iokit disclosure keeps the info-leak methodology",
			row:  intelligence.AppleCVEMatrixRow{Component: "IOMobileFrameBuffer", Category: "information_disclosure", VulnClass: "kernel", Impact: "An app may be able to disclose kernel memory"},
			want: "info-leak-aslr",
		},
		// --- negative guards: neighbouring routes must not move ---
		{
			name: "kernel corruption still grooms",
			row:  intelligence.AppleCVEMatrixRow{Component: "Kernel", Category: "memory_corruption", VulnClass: "kernel memory corruption", Impact: "An app may be able to corrupt kernel memory"},
			want: "kernel-groom-matrix",
		},
		{
			name: "kernel privesc still grooms",
			row:  intelligence.AppleCVEMatrixRow{Component: "Kernel", Category: "privilege_escalation", VulnClass: "privilege escalation", Impact: "A malicious app may be able to gain root privileges"},
			want: "kernel-groom-matrix",
		},
		{
			name: "webkit disclosure keeps the browser lane",
			row:  intelligence.AppleCVEMatrixRow{Component: "WebKit", Category: "information_disclosure", VulnClass: "process memory disclosure", Impact: "Processing web content may disclose kernel memory"},
			want: "browser-sandbox-chain",
		},
		{
			name: "filesystem disclosure keeps the filesystem lane",
			row:  intelligence.AppleCVEMatrixRow{Component: "smbfs", Category: "information_disclosure", VulnClass: "kernel memory disclosure", Impact: "Connecting to a malicious SMB share may disclose kernel memory"},
			want: "filesystem-kext",
		},
		{
			name: "non-kernel disclosure is not stolen by the kernel methodology",
			row:  intelligence.AppleCVEMatrixRow{Component: "Notes", Category: "information_disclosure", VulnClass: "sensitive user information disclosure", Impact: "An app may be able to view sensitive user information"},
			want: "lead-brainstorm",
		},
	}
	for _, tc := range cases {
		if got := appleCVESkillFromText(tc.row); got != tc.want {
			t.Errorf("%s: appleCVESkillFromText = %q, want %q", tc.name, got, tc.want)
		}
	}
}
