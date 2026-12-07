package intelligence

import (
	"fmt"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestZZDbgLive(t *testing.T) {
	learning.SetDataRoot("../../data/learning")
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	cases := []struct{ comp, vuln, cat, imp string }{
		{"CoreGraphics", "memory corruption", "remote_code_execution", "Processing maliciously crafted file may lead to arbitrary code execution."},
		{"WebKit", "memory corruption", "remote_code_execution", "Processing maliciously crafted file may lead to arbitrary code execution."},
		{"CoreText", "memory corruption", "remote_code_execution", "Processing maliciously crafted file may lead to arbitrary code execution."},
	}
	for _, c := range cases {
		row := AppleCVEMatrixRow{CVEID: "CVE-2026-86950", Component: c.comp, VulnClass: c.vuln, Category: c.cat, Impact: c.imp}
		fix, reason := DeriveAppleCVEPrescribedFix(row, ".")
		fmt.Printf("%-14s lane=%-24s -> %q reason=%q\n", c.comp, AppleCVECoverageLane(row), fix.MatchKey, reason)
	}
}
